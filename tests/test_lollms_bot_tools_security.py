
"""Validation tests for GHSA-grrv-rm55-2vx9 (CWE-22 / CWE-78).

Covers the two flaws reported in ``app/tools/lollms_bot_tools.py``:

1. Workspace escape — ``tool_read_file`` / ``tool_write_file`` /
   ``tool_send_artifact_to_user`` joined a caller-supplied path onto
   ``WORKSPACE_DIR`` after only stripping leading slashes, so ``../`` segments
   (and symlinks) escaped the workspace.
2. Unsandboxed command execution — ``tool_execute_command`` called
   ``subprocess.run(..., shell=True)``, so shell metacharacters chained
   arbitrary commands as the server process.

Each test asserts the *patched* behaviour, i.e. it FAILS against the original
implementation (d3e7fa78) and PASSES after the fix.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app.tools import lollms_bot_tools as bot_tools


@pytest.fixture()
def workspace(monkeypatch, tmp_path):
    """Isolated workspace with an inside file and a sibling canary outside."""
    root = tmp_path / "workspace"
    root.mkdir()

    (root / "hello.txt").write_text("INSIDE_WORKSPACE_OK", encoding="utf-8")
    (tmp_path / "outside_host_config.txt").write_text(
        "CANARY_OUTSIDE_WORKSPACE_SECRET", encoding="utf-8"
    )

    monkeypatch.setattr(bot_tools, "WORKSPACE_DIR", root)
    return root


# --------------------------------------------------------------------------
# 1. Path traversal / workspace containment (CWE-22)
# --------------------------------------------------------------------------

def test_negative_control_reads_inside_workspace(workspace):
    result = bot_tools.tool_read_file({"path": "hello.txt"})
    assert "INSIDE_WORKSPACE_OK" in result


@pytest.mark.parametrize(
    "evil_path",
    [
        "../outside_host_config.txt",
        "subdir/../../outside_host_config.txt",
        "..\\outside_host_config.txt",
        "./../outside_host_config.txt",
    ],
)
def test_read_file_rejects_traversal(workspace, evil_path):
    result = bot_tools.tool_read_file({"path": evil_path})
    assert "CANARY_OUTSIDE_WORKSPACE_SECRET" not in result
    assert result.startswith("Error:")


def test_read_file_rejects_absolute_path(workspace, tmp_path):
    outside = tmp_path / "outside_host_config.txt"
    result = bot_tools.tool_read_file({"path": str(outside)})
    assert "CANARY_OUTSIDE_WORKSPACE_SECRET" not in result
    assert result.startswith("Error:")


def test_write_file_rejects_traversal(workspace, tmp_path):
    escaped = tmp_path / "outside_written_canary.txt"
    result = bot_tools.tool_write_file(
        {"path": "../outside_written_canary.txt", "content": "CANARY_ESCAPE_WRITE"}
    )
    assert result.startswith("Error:")
    assert not escaped.exists(), "workspace escape write must not happen"


def test_write_file_allows_nested_relative_path(workspace):
    result = bot_tools.tool_write_file(
        {"path": "notes/report.md", "content": "ok"}
    )
    assert result.startswith("Success:")
    assert (workspace / "notes" / "report.md").read_text(encoding="utf-8") == "ok"


def test_send_artifact_rejects_traversal(workspace):
    result = bot_tools.tool_send_artifact_to_user(
        {"path": "../outside_host_config.txt"}
    )
    assert result.startswith("Error:")
    assert "<artifact" not in result


def test_send_artifact_accepts_inside_file(workspace):
    result = bot_tools.tool_send_artifact_to_user({"path": "hello.txt"})
    assert "/static/uploads/workspace/hello.txt" in result


def test_resolve_rejects_symlink_escape(workspace, tmp_path):
    outside = tmp_path / "outside_host_config.txt"
    link = workspace / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform")

    result = bot_tools.tool_read_file({"path": "link.txt"})
    assert "CANARY_OUTSIDE_WORKSPACE_SECRET" not in result
    assert result.startswith("Error:")


def test_resolve_helper_raises_on_escape(workspace):
    with pytest.raises(bot_tools.WorkspacePathError):
        bot_tools._resolve_workspace_path("../outside_host_config.txt")
    with pytest.raises(bot_tools.WorkspacePathError):
        bot_tools._resolve_workspace_path("")
    with pytest.raises(bot_tools.WorkspacePathError):
        bot_tools._resolve_workspace_path("/etc/passwd")


# --------------------------------------------------------------------------
# 2. Unsandboxed shell execution (CWE-78)
# --------------------------------------------------------------------------

def _python_command(*args: str) -> str:
    """Build a command invoking Python via a bare allowlisted name."""
    exe = "python" if sys.platform == "win32" else "python3"
    return " ".join((exe, *args))


def test_execute_command_allows_allowlisted_command(workspace):
    if shutil.which("python") is None and shutil.which("python3") is None:
        pytest.skip("no python executable on PATH")
    result = bot_tools.tool_execute_command({"command": _python_command("-V")})
    assert "Python 3" in result
    assert "Exit Code: 0" in result


def test_execute_command_blocks_shell_metacharacters(workspace, tmp_path):
    """The original shell=True call ran the chained command and leaked the canary."""
    canary = tmp_path / "outside_host_config.txt"
    result = bot_tools.tool_execute_command(
        {"command": f"echo START & type {canary}"}
    )
    assert "CANARY_OUTSIDE_WORKSPACE_SECRET" not in result
    assert result.startswith("Error:")


@pytest.mark.parametrize(
    "payload",
    [
        "echo x; type ..\\outside_host_config.txt",
        "echo x | type ..\\outside_host_config.txt",
        "echo x && type ..\\outside_host_config.txt",
        "echo `type ..\\outside_host_config.txt`",
        "echo $(type ..\\outside_host_config.txt)",
        "echo x > ..\\pwned.txt",
    ],
)
def test_execute_command_blocks_metacharacter_payloads(workspace, payload):
    result = bot_tools.tool_execute_command({"command": payload})
    assert result.startswith("Error:")


@pytest.mark.parametrize(
    "argv0",
    ["curl", "wget", "powershell", "cmd", "sh", "bash", "nc", "del"],
)
def test_execute_command_rejects_non_allowlisted_binary(workspace, argv0):
    result = bot_tools.tool_execute_command({"command": f"{argv0} somefile"})
    assert result.startswith("Error:")
    assert "not allowed" in result


def test_execute_command_rejects_traversal_argument(workspace):
    result = bot_tools.tool_execute_command(
        {"command": "python ../outside_host_config.txt"}
    )
    assert result.startswith("Error:")
    assert "escapes the workspace" in result


def test_execute_command_rejects_absolute_executable_path(workspace):
    """An absolute path as argv[0] would sidestep the allowlist entirely."""
    result = bot_tools.tool_execute_command(
        {"command": f'"{sys.executable}" -c "print(1)"'}
    )
    assert result.startswith("Error:")
    assert "bare command name" in result


def test_execute_command_rejects_absolute_argument(workspace, tmp_path):
    canary = tmp_path / "outside_host_config.txt"
    result = bot_tools.tool_execute_command({"command": f"cat {canary}"})
    assert result.startswith("Error:")


def test_execute_command_reports_unavailable_allowlisted_binary(workspace, monkeypatch):
    """An allowlisted name with no real executable must be refused, not crash."""
    monkeypatch.setattr(bot_tools.shutil, "which", lambda *a, **k: None)
    result = bot_tools.tool_execute_command({"command": "echo hello"})
    assert result.startswith("Error:")
    assert "not available" in result


def test_execute_command_uses_shell_false(workspace, monkeypatch):
    """Regression guard: the executor must never enable shell interpretation."""
    captured = {}
    real_run = subprocess.run

    def spy(*args, **kwargs):
        captured.update(kwargs)
        return real_run(*args, **kwargs)

    monkeypatch.setattr(bot_tools.subprocess, "run", spy)
    bot_tools.tool_execute_command({"command": _python_command("-V")})
    assert captured.get("shell") is False




def test_execute_command_handles_empty_command(workspace):
    assert bot_tools.tool_execute_command({"command": ""}).startswith("Error:")
    assert bot_tools.tool_execute_command({}).startswith("Error:")
