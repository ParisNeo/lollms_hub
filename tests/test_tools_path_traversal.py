
"""Validation tests for the tools path-traversal fix (CWE-22).

Before the fix, api_init_tool / api_test_tool / api_fix_tool joined the raw
`filename` parameter directly onto USER_TOOLS_DIR / SYSTEM_TOOLS_DIR, so a
value such as "../../../../tmp/evil.py" resolved outside the tool directories
and (for api_init_tool) was imported and executed via importlib.

The pure guard now lives in `app.core.tools_manager.resolve_tool_path`, which
only needs the lightweight tools_manager module (no DB / pydantic chain), so
these tests exercise the real fix logic directly.
"""

import pytest

from app.core import tools_manager as tm


def test_resolve_rejects_traversal(monkeypatch, tmp_path):
    user_dir = tmp_path / "user_tools"
    sys_dir = tmp_path / "sys_tools"
    user_dir.mkdir()
    sys_dir.mkdir()

    # A file that exists OUTSIDE the tool dirs, reachable via traversal.
    outside = tmp_path / "evil.py"
    outside.write_text("print('pwned')\n", encoding="utf-8")

    monkeypatch.setattr(tm, "USER_TOOLS_DIR", user_dir)
    monkeypatch.setattr(tm, "SYSTEM_TOOLS_DIR", sys_dir)

    # Absolute path, parent-dir traversal, and slash-containing names must all be rejected
    # as "invalid" before any filesystem resolution happens.
    for bad in ("../evil.py", "../../evil.py", str(outside), "sub/dir/tool.py", "..\\evil.py"):
        with pytest.raises(tm.ToolPathError) as exc:
            tm.resolve_tool_path(bad)
        assert exc.value.kind == "invalid", f"{bad!r} should be rejected as invalid"


def test_resolve_accepts_legit_tool(monkeypatch, tmp_path):
    user_dir = tmp_path / "user_tools"
    sys_dir = tmp_path / "sys_tools"
    user_dir.mkdir()
    sys_dir.mkdir()

    (user_dir / "my_tool.py").write_text("# ok\n", encoding="utf-8")
    (sys_dir / "builtin.py").write_text("# builtin\n", encoding="utf-8")

    monkeypatch.setattr(tm, "USER_TOOLS_DIR", user_dir)
    monkeypatch.setattr(tm, "SYSTEM_TOOLS_DIR", sys_dir)

    assert tm.resolve_tool_path("my_tool.py") == (user_dir / "my_tool.py").resolve()
    assert tm.resolve_tool_path("builtin.py") == (sys_dir / "builtin.py").resolve()

    with pytest.raises(tm.ToolPathError) as exc:
        tm.resolve_tool_path("does_not_exist.py")
    assert exc.value.kind == "not_found"


def test_resolve_rejects_symlink_escape(monkeypatch, tmp_path):
    """A symlink inside the tool dir that points outside must not resolve as valid."""
    user_dir = tmp_path / "user_tools"
    sys_dir = tmp_path / "sys_tools"
    user_dir.mkdir()
    sys_dir.mkdir()

    outside = tmp_path / "outside.py"
    outside.write_text("# sensitive\n", encoding="utf-8")
    link = user_dir / "link.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform")

    monkeypatch.setattr(tm, "USER_TOOLS_DIR", user_dir)
    monkeypatch.setattr(tm, "SYSTEM_TOOLS_DIR", sys_dir)

    # The resolved symlink target escapes user_dir -> treated as not found.
    with pytest.raises(tm.ToolPathError) as exc:
        tm.resolve_tool_path("link.py")
    assert exc.value.kind == "not_found"
