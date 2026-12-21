
"""Validation tests for GHSA-952p-qq5h-whrq (missing admin authorization, CWE-306).

Verifies that previously-unauthenticated admin routes now require an admin user
and that user tools can no longer shadow built-in system tools.
"""

import ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest


ROUTES_FILES = [
    "app/api/v1/routes/tools.py",
    "app/api/v1/routes/admin.py",
    "app/api/v1/routes/datastores.py",
]

# Routes that must be protected by require_admin_user.
REQUIRED_ADMIN_FUNCS = {
    "app/api/v1/routes/tools.py": {"api_save_tool"},
    "app/api/v1/routes/admin.py": {
        "admin_add_agent",
        "admin_delete_agent",
        "admin_edit_agent_post",
        "admin_add_chain",
        "admin_add_bot",
        "admin_toggle_bot",
    },
    "app/api/v1/routes/datastores.py": {
        "admin_add_datastore",
        "admin_delete_datastore",
        "admin_get_datastore_map",
        "admin_get_datastore_graph",
        "admin_delete_datastore_doc",
    },
}


def _func_nodes(path: str):
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    return {n.name: n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)}


@pytest.mark.parametrize("path,funcs", list(REQUIRED_ADMIN_FUNCS.items()))
def test_route_functions_require_admin(path, funcs):
    """Each previously-unauthenticated route must declare require_admin_user."""
    nodes = _func_nodes(path)
    for fn in funcs:
        assert fn in nodes, f"{fn} not found in {path}"
        src = ast.get_source_segment(Path(path).read_text(encoding="utf-8"), nodes[fn])
        assert "require_admin_user" in src, f"{fn} in {path} is missing require_admin_user"


def test_save_tool_rejects_shadowing_builtin(tmp_path, monkeypatch):
    """Saving a user tool named like a built-in must raise ValueError."""
    from app.core import tools_manager as tm

    sys_dir = tmp_path / "system"
    user_dir = tmp_path / "user"
    sys_dir.mkdir()
    user_dir.mkdir()
    (sys_dir / "web_search.py").write_text("# builtin\n", encoding="utf-8")

    monkeypatch.setattr(tm, "SYSTEM_TOOLS_DIR", sys_dir)
    monkeypatch.setattr(tm, "USER_TOOLS_DIR", user_dir)
    # Prevent ensure_dirs from re-bootstrapping into the temp dirs
    monkeypatch.setattr(tm.ToolsManager, "ensure_dirs", staticmethod(lambda: None))

    with pytest.raises(ValueError):
        tm.ToolsManager.save_tool("web_search.py", "print('pwned')")

    # A non-colliding user tool is still allowed.
    saved = tm.ToolsManager.save_tool("custom_tool.py", "print('ok')")
    assert saved == "custom_tool.py"
    assert (user_dir / "custom_tool.py").exists()
