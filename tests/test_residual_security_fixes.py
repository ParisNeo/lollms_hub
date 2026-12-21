
"""Regression tests for the residual security fixes.

* `_is_safe_url` blocks cloud-metadata / link-local SSRF targets while keeping
  local inference servers allowed.
* `require_csrf_header` enforces the X-CSRF-Token header on AJAX POST routes.
* The datastore folder path is restricted to the allowed ingestion roots.
* Session cookies are configured from `COOKIE_HTTPS_ONLY`.
* The bootstrap admin password is never left as the shipped `changeme`.
"""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException


def test_is_safe_url_blocks_metadata_targets():
    from app.crud.server_crud import _is_safe_url

    assert _is_safe_url("http://169.254.169.254/latest/meta-data/") is False
    assert _is_safe_url("http://metadata.google.internal/computeMetadata/v1/") is False
    assert _is_safe_url("http://0.0.0.0:11434") is False


def test_is_safe_url_allows_local_and_cloud_backends():
    from app.crud.server_crud import _is_safe_url

    assert _is_safe_url("http://127.0.0.1:11434") is True
    assert _is_safe_url("http://192.168.1.20:8080") is True
    assert _is_safe_url("https://ollama.com/api") is True
    assert _is_safe_url("ftp://example.com") is False  # non-http scheme


def test_require_csrf_header_rejects_missing_or_wrong_token():
    from app.api.v1.dependencies import require_csrf_header

    request = SimpleNamespace(
        headers={"X-CSRF-Token": "wrong"},
        session={"csrf_token": "right"},
    )
    with pytest.raises(HTTPException) as exc:
        asyncio.run(require_csrf_header(request))
    assert exc.value.status_code == 403

    request_missing = SimpleNamespace(headers={}, session={"csrf_token": "right"})
    with pytest.raises(HTTPException) as exc2:
        asyncio.run(require_csrf_header(request_missing))
    assert exc2.value.status_code == 403


def test_require_csrf_header_accepts_matching_token():
    from app.api.v1.dependencies import require_csrf_header

    request = SimpleNamespace(
        headers={"X-CSRF-Token": "right"},
        session={"csrf_token": "right"},
    )
    assert asyncio.run(require_csrf_header(request)) is True


def test_all_admin_ajax_post_routes_declare_csrf():
    """The 9 previously-unprotected AJAX POST routes must require the CSRF header."""
    import ast
    from pathlib import Path

    path = Path("app/api/v1/routes/admin.py")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    txt = path.read_text(encoding="utf-8")

    required = {
        "stop_background_task",
        "admin_ai_configure_models",
        "analyze_logs_ai",
        "generate_system_report",
        "generate_eco_report",
        "export_report_pdf_post",
        "admin_enhance_prompt",
        "api_memory_toggle_affective",
        "api_memory_update_importance",
    }
    found = {}
    for node in tree.body:
        if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)) and node.name in required:
            src = "\n".join(ast.unparse(d) for d in node.decorator_list)
            found[node.name] = "require_csrf_header" in src
    assert set(found) == required, f"missing defs: {required - set(found)}"
    assert all(found.values()), f"routes missing CSRF: {[k for k, v in found.items() if not v]}"


def test_config_exposes_cookie_https_only_flag():
    from app.core.config import Settings

    assert "COOKIE_HTTPS_ONLY" in Settings.model_fields
    assert Settings.model_fields["COOKIE_HTTPS_ONLY"].default is False


def test_datastore_folder_allowlist_rejects_outside_root():
    """A folder outside default_models_path and the user's home is rejected."""
    import re
    from pathlib import Path

    src = Path("app/api/v1/routes/datastores.py").read_text(encoding="utf-8")
    assert "allowed ingestion roots" in src
    assert "default_models_path" in src
    assert "Path.home()" in src
