
# Release Notes — v9.0.3

**Release date:** 2026-12-21
**Previous release:** v9.0.2

This release introduces a published Docker image workflow, hardens the Docker build for reproducibility and supply-chain safety, and fixes a path-traversal vulnerability in the tool-management endpoints.

---

## ✨ Highlights

- 🐳 **Pre-built Docker image on GitHub Container Registry (GHCR)** — pull `ghcr.io/parisneo/lollms-hub` instead of building locally.
- 🔒 **Security fix: path traversal in tool endpoints (CWE-22)** — arbitrary-file execution/read in `api_init_tool` / `api_test_tool` / `api_fix_tool` is now blocked.
- 🧱 **Hardened, reproducible Docker builds** — lockfile-pinned installs, `.dockerignore`, and SHA-pinned GitHub Actions.

---

## 🐳 Docker & CI/CD

### New: GHCR Docker publish workflow (`#61`)
- Added `.github/workflows/docker-publish.yml` that builds the root `Dockerfile` and publishes to `ghcr.io/<owner>/lollms-hub`.
- **Triggers:** pushes to `main`, `v*` tags, pull requests to `main`, and manual `workflow_dispatch`.
- **Tags:** branch, tag, `sha-<commit>`, and `latest` (restricted to the default branch).
- **Safety:** least-privilege permissions (`contents: read`, `packages: write`); GHCR login and push are gated off pull requests, so PRs build-only and never publish.
- **README:** documented the new "Option A — pull the published image" path alongside the existing local-build option.

### Docker build hardening
- **Deterministic installs:** the `Dockerfile` now copies `poetry.lock` and runs `poetry install --sync`, so image builds are reproducible and pinned to the lockfile.
- **Lean, secret-free context:** added a root `.dockerignore` excluding `.git`, `.env*`, `*.db`, `.ssl/`, `.lollms*`, tests/benchmarks/assets/docs, frontend/CI files, and Python/OS artifacts.
- **Supply-chain safety:** all workflow actions are pinned to commit SHAs (with version comments): `actions/checkout`, `docker/setup-buildx-action`, `docker/login-action`, `docker/metadata-action`, and `docker/build-push-action`.

---

## 🔒 Security

### Fix: path traversal / arbitrary Python execution in tool endpoints (CWE-22)
- `api_init_tool`, `api_test_tool`, and `api_fix_tool` previously joined the raw `filename` form field directly onto the user/system tool directories, allowing a value like `../../../../tmp/evil.py` to resolve outside the tool directories — and `api_init_tool` would then import and execute that file.
- **Mitigation:** added `resolve_tool_path()` + `ToolPathError` in `app/core/tools_manager.py`. It rejects filenames containing path separators or parent references and verifies the fully resolved path (defeating symlink escapes) stays within the tool directories. The route handler maps invalid names to HTTP 400 and missing files to HTTP 404.
- **Tests:** added `tests/test_tools_path_traversal.py` covering traversal rejection, legitimate lookups, and symlink-escape protection.

### Hardening (pre-existing issues addressed)
- Markdown rendered into templates (evaluation reports) is sanitized through a strict allowlist (`render_safe_markdown`) before reaching `| safe` sinks.

---

## 📋 Upgrade Notes

- **Pulling the image:** `docker pull ghcr.io/parisneo/lollms-hub:latest`. Forks should replace `parisneo` with their own GitHub owner.
- **No breaking API changes** in this release.
- If you build locally, rebuild the image to pick up the lockfile-pinned dependencies (`docker build -t lollms-hub .`).

## 🧪 Verification

- `tests/test_tools_path_traversal.py`: 2 passed, 1 skipped (symlink case not supported on all platforms).
- Docker publish workflow validated as well-formed YAML with SHA-pinned actions.
- `.dockerignore` verified not to exclude any Dockerfile copy target (`app/`, `gunicorn_conf.py`, `pyproject.toml`, `poetry.lock`).

## 🙏 Contributors

- **@whatnick** — GHCR Docker publish workflow (`#61`).
- **@ParisNeo** — maintainer review & merge.

---

*Version reference:* `pyproject.toml` currently declares `version = "10.0.0"`; this release note documents the changes landing on `main` after tag `v9.0.2` as **v9.0.3**. Align the package version before tagging if you want the tag and metadata to match.
