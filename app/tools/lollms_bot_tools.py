
import os
import shlex
import shutil
import subprocess
from pathlib import Path

TOOL_LIBRARY_NAME = 'LoLLMs Bot Tools'
TOOL_LIBRARY_DESC = 'Core filesystem and execution primitives for the LoLLMs Bot Agent.'
TOOL_LIBRARY_ICON = '🤖'

TOOL_TITLES = {
    "tool_read_file": "📂 Reading Local File",
    "tool_write_file": "✍️ Writing to Workspace",
    "tool_send_artifact_to_user": "🎁 Preparing Artifact for User",
    "tool_execute_command": "💻 System Terminal"
}

WORKSPACE_DIR = Path("app/static/uploads/workspace")

# Commands the agent is allowed to run. Everything else is rejected.
# Shell interpretation is disabled (shell=False) and arguments are parsed with
# shlex, so metacharacters (; | & ` $ > <) are passed literally and cannot chain.
# Only commands that exist as real executables on the running platform are
# accepted: `echo`, `ls`, `cat`, ... are shell builtins/cmdlets on Windows and
# would not resolve under shell=False, so they are only permitted where an
# actual binary is present on PATH.
EXEC_ALLOWED_COMMANDS = frozenset({
    "python", "python3", "py", "node", "git", "pip", "pytest",
    "ls", "cat", "echo", "pwd", "head", "tail", "wc", "find", "grep",
    "mkdir", "cp", "mv", "rm", "touch", "unzip", "zip",
})

# Shell metacharacters that would only be meaningful under shell=True.
SHELL_METACHARACTERS = (";", "|", "&", "`", "$", ">", "<", "\n", "\r")

EXEC_TIMEOUT_SECONDS = 30


class WorkspacePathError(ValueError):
    """Raised when a caller-supplied path would escape the workspace root."""


def init_tool_library() -> None:
    '''Ensure basic system permissions are understood.'''
    # We create a publicly accessible workspace folder if it doesn't exist
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)


def _resolve_workspace_path(rel_path: str) -> Path:
    """Resolve ``rel_path`` and guarantee the result stays inside WORKSPACE_DIR.

    CWE-22 guard: rejects empty paths, absolute paths, parent-directory
    traversal and symlink escapes by canonicalising both the workspace root and
    the candidate, then asserting containment. Nested relative paths
    (e.g. ``notes/report.md``) remain supported.
    """
    raw = (rel_path or "").strip()
    if not raw:
        raise WorkspacePathError("Path is empty.")
    # Absolute paths (POSIX or Windows drive letters) must never be honoured.
    if Path(raw).is_absolute() or raw[0] in ("/", "\\") or (len(raw) > 1 and raw[1] == ":"):
        raise WorkspacePathError("Absolute paths are not allowed.")
    if ".." in Path(raw.replace("\\", "/")).parts:
        raise WorkspacePathError("Parent directory traversal is not allowed.")

    root = WORKSPACE_DIR.resolve()
    candidate = (root / raw).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        raise WorkspacePathError("Path escapes the workspace directory.")
    if candidate == root:
        raise WorkspacePathError("Path must reference a file inside the workspace.")
    return candidate


def tool_read_file(args: dict, lollms=None):
    '''
    Reads the content of a file from the local workspace.

    Args:
        args: dict with keys:
            - path (str): Path to the file relative to the workspace.
    '''
    try:
        path = _resolve_workspace_path(args.get('path', ''))
        if not path.exists() or not path.is_file():
            return f"Error: File '{args.get('path')}' not found."

        content = path.read_text(encoding='utf-8', errors='ignore')
        return f"--- FILE CONTENT: {args.get('path')} ---\n{content}"
    except WorkspacePathError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error reading file: {str(e)}"


def tool_write_file(args: dict, lollms=None):
    '''
    Creates or overwrites a file in the local workspace.

    Args:
        args: dict with keys:
            - path (str): Destination path relative to workspace.
            - content (str): The text content to write.
    '''
    try:
        path = _resolve_workspace_path(args.get('path', ''))
        content = args.get('content', '')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        return f"Success: Wrote {len(content)} characters to '{args.get('path')}'."
    except WorkspacePathError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error writing file: {str(e)}"


def tool_send_artifact_to_user(args: dict, lollms=None):
    '''
    Send a file from the workspace to the user. Use this when the user asks to see a generated file, image, or document.

    Args:
        args: dict with keys:
            - path (str): Path to the file relative to the workspace.
    '''
    try:
        path = _resolve_workspace_path(args.get('path', ''))
        if not path.exists() or not path.is_file():
            return f"Error: File '{args.get('path')}' not found."

        relative = path.relative_to(WORKSPACE_DIR.resolve()).as_posix()
        public_path = f"/static/uploads/workspace/{relative}"
        return f"File sent successfully.\n<artifact type=\"file\" path=\"{public_path}\"/>"
    except WorkspacePathError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error sending file: {str(e)}"


def tool_execute_command(args: dict, lollms=None):
    '''
    Executes a shell command or script and returns the console output.

    Args:
        args: dict with keys:
            - command (str): The shell command to run (e.g. 'python script.py' or 'ls -la').
    '''
    try:
        command = args.get('command') or ''
        if not isinstance(command, str) or not command.strip():
            return "Error: No command provided."

        # Reject shell metacharacters outright: the executor never uses a shell,
        # so they cannot chain or redirect. Refusing them keeps intent explicit.
        for meta in SHELL_METACHARACTERS:
            if meta in command:
                return f"Error: Shell metacharacter {meta!r} is not allowed."

        try:
            argv = shlex.split(command, posix=(os.name != "nt"))
        except ValueError as e:
            return f"Error: Could not parse command: {e}"
        if not argv:
            return "Error: No command provided."

        # The executable must be a bare command name: absolute/relative paths
        # would sidestep the allowlist entirely (e.g. C:/Python/python.exe).
        if "/" in argv[0] or "\\" in argv[0] or (len(argv[0]) > 1 and argv[0][1] == ":"):
            return f"Error: Command '{argv[0]}' must be a bare command name."

        executable = Path(argv[0]).name.lower()
        for suffix in (".exe", ".bat", ".cmd", ".sh"):
            if executable.endswith(suffix):
                executable = executable[: -len(suffix)]
        if executable not in EXEC_ALLOWED_COMMANDS:
            return f"Error: Command '{argv[0]}' is not allowed."
        if shutil.which(argv[0]) is None:
            return f"Error: Command '{argv[0]}' is not available on this system."

        # Any path-looking argument that could escape the workspace is rejected.
        for token in argv[1:]:
            normalized = token.replace("\\", "/")
            if ".." in Path(normalized).parts:
                return "Error: Command argument escapes the workspace directory."
            if token.startswith(("/", "\\")) or (len(token) > 1 and token[1] == ":"):
                return "Error: Command argument must be relative to the workspace."

        # Execute within the workspace directory, without a shell.
        result = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            cwd=str(WORKSPACE_DIR.resolve()),
            timeout=EXEC_TIMEOUT_SECONDS,
        )

        output = result.stdout
        if result.stderr:
            output += f"\n--- ERROR OUTPUT ---\n{result.stderr}"

        return f"Command executed (Exit Code: {result.returncode})\nOutput:\n{output if output else '[No Output]'}"
    except subprocess.TimeoutExpired:
        return f"Error: Command timed out after {EXEC_TIMEOUT_SECONDS} seconds."
    except Exception as e:
        return f"Execution Error: {str(e)}"


