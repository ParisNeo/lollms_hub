
"""Performance regression tests for the optimization pass.

These assert the *shape* of the hot paths (query counts, cache hits) so the
optimizations cannot silently regress.
"""

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# 1. get_metadata_map: single bulk query instead of N per-model queries
# ---------------------------------------------------------------------------
def test_get_metadata_map_issues_single_query(tmp_path):
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session
    from app.database.base import Base
    from app.database.models import ModelMetadata
    from app.crud import model_metadata_crud as mm

    engine = create_engine(f"sqlite:///{tmp_path / 'perf.db'}")
    Base.metadata.create_all(engine)

    queries = []

    @event.listens_for(engine, "before_cursor_execute")
    def _count(conn, cursor, statement, parameters, context, executemany):
        queries.append(statement)

    with Session(engine) as session:
        session.add_all([
            ModelMetadata(model_name=f"model-{i}", priority=i)
            for i in range(10)
        ])
        session.commit()

        queries.clear()
        # Use a sync session wrapped so the async CRUD can execute its select.
        class _AsyncAdapter:
            def __init__(self, s):
                self._s = s

            async def execute(self, stmt):
                return self._s.execute(stmt)

        mapping = _run(mm.get_metadata_map(_AsyncAdapter(session), [f"model-{i}" for i in range(10)]))

    assert len(mapping) == 10
    assert len(queries) == 1, f"expected 1 bulk query, got {len(queries)}"


# ---------------------------------------------------------------------------
# 2. get_settings: cache hit avoids any DB access
# ---------------------------------------------------------------------------
def test_get_settings_cache_hit_skips_database(monkeypatch):
    from app.api.v1 import dependencies as dep

    state = SimpleNamespace(settings={"cached": True}, settings_cached_at=0.0)
    # Mark the cache as freshly populated and generation-matched.
    import time
    state.settings_cached_at = time.monotonic()
    state.settings_cached_generation = dep._settings_generation
    request = SimpleNamespace(app=SimpleNamespace(state=state), url=SimpleNamespace(path="/admin/dashboard"))

    # If the cache is consulted first, the DB module is never imported/used.
    called = {"db": False}

    import app.database.session as session_module

    def _boom(*a, **k):
        called["db"] = True
        raise AssertionError("DB should not be touched on a cache hit")

    monkeypatch.setattr(session_module, "AsyncSessionLocal", _boom)

    result = _run(dep.get_settings(request))
    assert result == {"cached": True}
    assert called["db"] is False


# ---------------------------------------------------------------------------
# 3. server_crud.get_active_servers filters in SQL
# ---------------------------------------------------------------------------
def test_get_active_servers_filters_in_sql():
    import inspect
    from app.crud import server_crud

    src = inspect.getsource(server_crud.get_active_servers)
    assert "is_active" in src
    assert ".filter(" in src or ".where(" in src
