
"""Validation tests for the security/robustness hardening pass.

Covers three root-cause fixes:

1. `app/api/v1/dependencies.py::rate_limiter` / `login_rate_limiter`
   — the 429 HTTPException used to be raised *inside* the `try` block, so the
   broad `except Exception` swallowed it and the limit was never enforced.
2. `app/api/v1/dependencies.py::get_valid_api_key`
   — the internal SECRET_KEY comparison used `==` (non-constant-time).
3. `app/api/v1/routes/tools.py::execute_tool_universally`
   — a logging handler was leaked and a non-tuple value returned on the
   "function not found" path (crashing callers that unpack `(result, logs)`).
"""

import asyncio
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

# Allow running from repository root without an installed package.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class _FakeRedis:
    """Minimal async Redis double used by the rate-limiter dependencies."""

    def __init__(self):
        self.store = {}

    async def incr(self, key):
        self.store[key] = self.store.get(key, 0) + 1
        return self.store[key]

    async def get(self, key):
        value = self.store.get(key)
        return None if value is None else str(value)

    async def expire(self, key, seconds):
        return True

    async def ttl(self, key):
        return 60


def _make_request(redis_client):
    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(redis=redis_client)),
        client=SimpleNamespace(host="127.0.0.1"),
    )


def test_login_rate_limiter_actually_blocks_after_five_failures():
    from app.api.v1.dependencies import login_rate_limiter

    redis_client = _FakeRedis()
    redis_client.store["login_fail:127.0.0.1"] = 5
    request = _make_request(redis_client)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(login_rate_limiter(request))
    assert exc.value.status_code == 429


def test_login_rate_limiter_allows_under_threshold():
    from app.api.v1.dependencies import login_rate_limiter

    redis_client = _FakeRedis()
    redis_client.store["login_fail:127.0.0.1"] = 2
    request = _make_request(redis_client)

    assert asyncio.run(login_rate_limiter(request)) is True


def test_rate_limiter_actually_blocks_over_limit():
    from app.api.v1.dependencies import rate_limiter

    redis_client = _FakeRedis()
    request = _make_request(redis_client)
    api_key = SimpleNamespace(
        key_prefix="op_test",
        rate_limit_requests=2,
        rate_limit_window_minutes=1,
    )
    settings = SimpleNamespace(rate_limit_requests=10, rate_limit_window_minutes=1)

    async def run():
        assert await rate_limiter(request, api_key=api_key, settings=settings) is True
        assert await rate_limiter(request, api_key=api_key, settings=settings) is True
        await rate_limiter(request, api_key=api_key, settings=settings)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(run())
    assert exc.value.status_code == 429
    assert "Retry-After" in exc.value.headers


def test_rate_limiter_degrades_gracefully_when_redis_unavailable():
    from app.api.v1.dependencies import rate_limiter

    class _BrokenRedis:
        async def incr(self, key):
            raise ConnectionError("redis down")

    request = _make_request(_BrokenRedis())
    api_key = SimpleNamespace(key_prefix="op_test", rate_limit_requests=1, rate_limit_window_minutes=1)
    settings = SimpleNamespace(rate_limit_requests=1, rate_limit_window_minutes=1)

    assert asyncio.run(rate_limiter(request, api_key=api_key, settings=settings)) is True


def test_secret_key_bypass_still_works():
    import app.core.config as config_module
    from app.api.v1.dependencies import get_valid_api_key

    original = config_module.settings.SECRET_KEY
    config_module.settings.SECRET_KEY = "super-secret-key"
    try:
        request = SimpleNamespace(session={"user_id": "1"}, state=SimpleNamespace())
        api_key = asyncio.run(
            get_valid_api_key(request=request, db=None, auth_header="Bearer super-secret-key")
        )
    finally:
        config_module.settings.SECRET_KEY = original

    assert api_key.id == 0
    assert api_key.is_active is True


def test_execute_tool_universally_returns_tuple_when_function_missing():
    from app.api.v1.routes.tools import execute_tool_universally

    user = SimpleNamespace(tool_settings={})
    code = "def tool_present(args):\n    return 'ok'\n"

    result, logs = execute_tool_universally(code, "tool_missing", {}, user, "lib")
    assert isinstance(result, str)
    assert "not found" in result
    assert isinstance(logs, str)


def test_execute_tool_universally_does_not_leak_logging_handlers():
    from app.api.v1.routes.tools import execute_tool_universally

    root_logger = logging.getLogger()
    before = len(root_logger.handlers)
    user = SimpleNamespace(tool_settings={})

    with pytest.raises(SyntaxError):
        execute_tool_universally("def broken(:\n", "tool_x", {}, user, "lib")

    assert len(root_logger.handlers) == before
