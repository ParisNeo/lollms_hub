import logging
from fastapi import Depends, HTTPException, status, Request, Form, Header
from fastapi.security import APIKeyHeader
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as redis
import time
import secrets
import hmac

from app.schema.settings import AppSettingsModel # <-- NEW
from app.database.session import get_db
from app.crud import apikey_crud
from app.core.security import verify_api_key, get_api_key_hash
from app.database.models import APIKey

logger = logging.getLogger(__name__)
api_key_header = APIKeyHeader(name="Authorization", auto_error=False)

# Settings are cached in app.state for this many seconds. Writes through
# settings_crud.update_app_settings invalidate the cache immediately.
SETTINGS_CACHE_TTL = 5.0
_settings_generation = 0


def invalidate_settings_cache(app=None) -> None:
    """Force the next get_settings() call to re-read the database.

    Bumps a process-wide generation counter so every app instance's cache
    (main port + OpenAI port) is invalidated at once.
    """
    global _settings_generation
    _settings_generation += 1
    if app is not None and hasattr(app, "state"):
        app.state.settings_cached_at = 0.0


# --- NEW: Dependency to get DB-loaded settings ---
async def get_settings(request: Request) -> AppSettingsModel:
    """Authoritative settings provider with a short-lived cache.

    The previous implementation hit the database and re-validated the whole
    settings blob on *every* ``/admin`` request. Settings only change through
    ``settings_crud.update_app_settings`` (which invalidates this cache), so a
    brief TTL cache is safe and removes a DB round-trip from every admin page.
    """
    state = request.app.state
    cached = getattr(state, "settings", None)
    fresh_at = getattr(state, "settings_cached_at", 0.0)
    cached_gen = getattr(state, "settings_cached_generation", -1)

    if (
        cached is not None
        and cached_gen == _settings_generation
        and (time.monotonic() - fresh_at) < SETTINGS_CACHE_TTL
    ):
        return cached

    from app.database.session import AsyncSessionLocal
    from app.crud import settings_crud

    async with AsyncSessionLocal() as db:
        db_settings_obj = await settings_crud.get_app_settings(db)

    if db_settings_obj:
        new_settings = AppSettingsModel.model_validate(db_settings_obj.settings_data)
        state.settings = new_settings
        state.settings_cached_at = time.monotonic()
        state.settings_cached_generation = _settings_generation
        return new_settings

    # Fallback: DB row missing — keep whatever is in state (or None).
    return cached

# --- CSRF Token Generation and Validation ---
async def get_csrf_token(request: Request) -> str:
    """Get CSRF token from session or create a new one."""
    if "csrf_token" not in request.session:
        request.session["csrf_token"] = secrets.token_hex(32)
    return request.session["csrf_token"]

async def validate_csrf_token(request: Request, csrf_token: str = Form(...)):
    """Dependency to validate CSRF token from a form submission."""
    stored_token = await get_csrf_token(request)
    if not stored_token or not secrets.compare_digest(csrf_token, stored_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token mismatch")
    return True

async def validate_csrf_token_header(request: Request, x_csrf_token: str = Header(..., alias="X-CSRF-Token")):
    """Dependency to validate CSRF token from an X-CSRF-Token header for AJAX/fetch requests."""
    stored_token = await get_csrf_token(request)
    if not stored_token or not secrets.compare_digest(x_csrf_token, stored_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token mismatch")
    return True


async def require_csrf_header(request: Request) -> bool:
    """Validate the X-CSRF-Token header for state-changing AJAX endpoints.

    Returns 403 when the header is missing or does not match the session token.
    A per-session token is always provisioned by ``get_template_context`` and
    forwarded automatically by the global fetch wrapper in ``base.html``.
    """
    header_token = request.headers.get("X-CSRF-Token")
    stored_token = await get_csrf_token(request)
    if not header_token or not stored_token or not secrets.compare_digest(header_token, stored_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token mismatch")
    return True

# --- Login Rate Limiting Dependency ---
async def login_rate_limiter(request: Request):
    redis_client: redis.Redis = request.app.state.redis
    if not redis_client:
        return True

    client_ip = request.client.host
    key = f"login_fail:{client_ip}"

    # Only the Redis I/O is guarded: a raised HTTPException must propagate so the
    # rate limit is actually enforced (previously it was swallowed by the broad
    # `except Exception`, silently disabling brute-force protection).
    try:
        current_fails = await redis_client.get(key)
        ttl = await redis_client.ttl(key) if current_fails else 0
    except Exception as e:
        logger.error(f"Could not connect to Redis for login rate limiting: {e}")
        return True

    if current_fails and int(current_fails) >= 5:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {ttl} seconds."
        )
    return True

# --- IP Filtering Dependency ---
async def ip_filter(request: Request, settings: AppSettingsModel = Depends(get_settings)):
    client_ip = request.client.host
    allowed_ips = [ip.strip() for ip in settings.allowed_ips.split(',') if ip.strip()]
    denied_ips = [ip.strip() for ip in settings.denied_ips.split(',') if ip.strip()]

    if "*" not in allowed_ips and allowed_ips and client_ip not in allowed_ips:
        logger.warning(f"IP address {client_ip} denied by allow-list.")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="IP address not allowed")
    if denied_ips and client_ip in denied_ips:
        logger.warning(f"IP address {client_ip} denied by deny-list.")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="IP address has been blocked")
    return True

# --- API Key Authentication Dependency ---
async def get_valid_api_key(
    request: Request,
    db: AsyncSession = Depends(get_db),
    auth_header: str = Depends(api_key_header),
) -> APIKey:
    if not auth_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header is missing",
        )

    # --- INTERNAL SYSTEM BYPASS (PRIORITY) ---
    # Check if the header matches the SECRET_KEY exactly or as the token in a Bearer scheme.
    from app.core.config import settings
    
    # Extract token and strip any whitespace/quotes that might have leaked from .env or headers
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip().strip('"').strip("'")
    else:
        raw_token = auth_header.strip().strip('"').strip("'")
    
    target_key = settings.SECRET_KEY.strip().strip('"').strip("'")

    # Constant-time comparison prevents timing-based recovery of the internal key.
    if hmac.compare_digest(raw_token, target_key):
        # Return a synthetic system key object
        # REPAIR MISSION: Try to associate with the actual session user if available
        # to ensure side-panel memories save to the admin profile.
        from app.database.models import User
        session_user_id = request.session.get("user_id")
        
        if session_user_id:
            from app.crud import user_crud
            # We use a sync-safe check or just rely on the ID
            user = User(id=int(session_user_id), username="admin", is_admin=True)
        else:
            user = User(id=0, username="system_internal", is_admin=True)
            
        return APIKey(id=0, key_name="Internal System", key_prefix="sys_internal", is_active=True, is_revoked=False, user_id=user.id, user=user)

    # --- STANDARD KEY ENFORCEMENT ---
    if not auth_header.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication scheme. Use 'Bearer <api_key>'.",
        )

    parts = auth_header.split(" ", 1)
    if len(parts) < 2:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key format",
        )
    api_key_str = parts[1]

    try:
        prefix, secret = api_key_str.rsplit("_", 1)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key format",
        )

    # --- TIMING ATTACK FIX: Always perform hash verification ---
    # Look up the API key by prefix
    db_api_key = await apikey_crud.get_api_key_by_prefix(db, prefix=prefix)
    
    # Prepare a dummy hash for constant-time comparison when key doesn't exist
    # This ensures the timing of the hash verification is always similar
    if db_api_key is None:
        # Use a fixed dummy hash that will never match
        # This ensures we always perform a hash comparison, preventing timing attacks
        # that could reveal whether a prefix exists
        dummy_hash = "$2b$12$" + "0" * 53  # Valid-looking bcrypt hash format that will fail verification
        verify_api_key(secret, dummy_hash)  # Always fails, but takes similar time
        
        # Generic error message to prevent information leakage
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API Key"
        )

    # If key exists but is revoked or inactive, still verify hash first (timing protection)
    # then reject with appropriate message
    needs_hash_check = True
    
    if db_api_key.is_revoked:
        # Perform hash verification anyway to maintain constant timing
        verify_api_key(secret, db_api_key.hashed_key)
        logger.warning(f"Attempt to use revoked API key with prefix '{prefix}'.")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="API Key has been revoked"
        )

    if not db_api_key.is_active:
        # Perform hash verification anyway to maintain constant timing
        verify_api_key(secret, db_api_key.hashed_key)
        logger.warning(f"Attempt to use disabled API key with prefix '{prefix}'.")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="API Key is disabled"
        )

    # Only verify the hash if we haven't already (for valid, active, non-revoked keys)
    if not verify_api_key(secret, db_api_key.hashed_key):
        logger.warning(f"Invalid secret for API key with prefix '{prefix}'.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API Key"
        )

    request.state.api_key = db_api_key
    return db_api_key

# --- Rate Limiting Dependency ---
async def rate_limiter(
    request: Request,
    api_key: APIKey = Depends(get_valid_api_key),
    settings: AppSettingsModel = Depends(get_settings),
):
    redis_client: redis.Redis = request.app.state.redis
    if not redis_client:
        return True

    if api_key.rate_limit_requests is not None and api_key.rate_limit_window_minutes is not None:
        limit = api_key.rate_limit_requests
        window_minutes = api_key.rate_limit_window_minutes
    else:
        limit = settings.rate_limit_requests
        window_minutes = settings.rate_limit_window_minutes
    
    window = window_minutes * 60
    key = f"rate_limit:{api_key.key_prefix}"

    try:
        current_requests = await redis_client.incr(key)
        if current_requests == 1:
            await redis_client.expire(key, window)
        ttl = await redis_client.ttl(key) if current_requests > limit else 0
    except Exception as e:
        logger.error(f"Could not connect to Redis for rate limiting: {e}")
        return True

    # Enforced outside the try/except so the 429 is never swallowed.
    if current_requests > limit:
        logger.warning(f"Rate limit exceeded for API key prefix: {api_key.key_prefix}")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Try again in {ttl} seconds.",
            headers={"Retry-After": str(ttl)}
        )
    return True
