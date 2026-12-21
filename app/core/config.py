
from typing import Optional

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# The value that used to ship as the hard-coded default SECRET_KEY. It is
# public (it is in the git history), so it must never be used to sign sessions
# or encrypt stored credentials.
_LEGACY_DEFAULT_SECRET = (
    "dd2a57833f4a2115b02644c3c332822d5b6e405d542a2258c422fb39a8e97b10"
)

# Where a generated per-install secret is persisted so that sessions and
# encrypted credentials survive restarts.
_SECRET_KEY_FILE = ".secret_key"


def _resolve_secret_key() -> str:
    """Resolve a secret key safe to use for signing and encryption.

    Priority:
      1. A non-legacy value supplied via the environment / .env file.
      2. A previously generated value persisted in ``.secret_key``.
      3. A freshly generated random value (persisted for next boot).
    """
    import os
    import secrets as _secrets
    from pathlib import Path

    env_value = os.environ.get("SECRET_KEY", "").strip()
    if env_value and env_value != _LEGACY_DEFAULT_SECRET:
        return env_value

    secret_file = Path(_SECRET_KEY_FILE)
    try:
        if secret_file.is_file():
            persisted = secret_file.read_text(encoding="utf-8").strip()
            if persisted and persisted != _LEGACY_DEFAULT_SECRET:
                return persisted
    except OSError:
        pass

    generated = _secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding="utf-8")
        try:
            os.chmod(secret_file, 0o600)
        except OSError:
            pass  # Windows: chmod is limited
    except OSError:
        pass
    return generated


class Settings(BaseSettings):
    # --- Bootstrap Settings ---
    # These are the only settings read from the .env file.
    DATABASE_URL: str = "sqlite+aiosqlite:///./lollms_hub.db"
    ADMIN_USER: str = "admin"
    ADMIN_PASSWORD: str = "changeme"
    PROXY_PORT: int = 8080
    OPENAI_PROXY_PORT: int = 8081
    # Override via .env / environment for production deployments. If unset (or
    # left at the legacy public default) a random per-install key is generated.
    SECRET_KEY: str = ""
    # Set to true in production behind TLS so session cookies are sent over
    # HTTPS only.
    COOKIE_HTTPS_ONLY: bool = False

    # --- App Info (Hardcoded) ---
    APP_NAME: str = "lollms hub"
    APP_VERSION: str = "10.0.0"
    LOG_LEVEL: str = "info"

    @model_validator(mode="after")
    def _ensure_secret_key(self) -> "Settings":
        if not self.SECRET_KEY or self.SECRET_KEY.strip() == _LEGACY_DEFAULT_SECRET:
            self.SECRET_KEY = _resolve_secret_key()
        return self

    class Config:
        env_file = ".env"
        case_sensitive = True
        extra = "ignore"  # <-- THIS IS THE FIX


# This `settings` object is now only used for bootstrapping.
# The rest of the app will use settings loaded from the DB.
settings = Settings()
