import secrets
from typing import List, Optional

from passlib.context import CryptContext

# Hashing context for user passwords
# --- FIX: Add "sha256_crypt" as a legacy scheme.
# This allows the system to verify passwords that were hashed with this older method.
# The 'deprecated="auto"' setting ensures that bcrypt is used for all new hashes.
pwd_context = CryptContext(
    schemes=["bcrypt", "sha256_crypt"], 
    deprecated="auto"
)

# Hashing context for API keys. Using a different scheme for domain separation.
api_key_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    # No changes needed here. Passlib automatically handles the verification
    # against all schemes listed in the context.
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_api_key(plain_key: str, hashed_key: str) -> bool:
    """Verifies a plain API key against its hash."""
    return api_key_context.verify(plain_key, hashed_key)


def get_api_key_hash(api_key: str) -> str:
    """Hashes an API key."""
    return api_key_context.hash(api_key)


def generate_secure_api_key() -> (str, str, str):
    """Generates a new secure API key with a prefix and a secret part."""
    prefix = f"op_{secrets.token_urlsafe(8)}"
    secret = secrets.token_urlsafe(32)
    return f"{prefix}_{secret}", prefix, secret


# --- Safe HTML / Markdown Rendering ---
# Allowlist of HTML tags/attributes that are safe to render in reports/PDFs.
# The URI allowlist (http, https, mailto) is the root-cause defense against
# javascript:/file:/vbscript: scheme injection through rendered Markdown links.
ALLOWED_HTML_TAGS = frozenset({
    "a", "abbr", "b", "blockquote", "br", "code", "dd", "del", "div",
    "dl", "dt", "em", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img",
    "ins", "li", "ol", "p", "pre", "s", "span", "strong", "sub", "sup",
    "table", "tbody", "td", "tfoot", "th", "thead", "tr", "ul",
})
ALLOWED_HTML_ATTRIBUTES = {
    "a": ["href", "title", "rel", "target"],
    "img": ["src", "alt", "title"],
    "th": ["align"],
    "td": ["align"],
    "code": ["class"],
    "pre": ["class"],
}
ALLOWED_URI_SCHEMES = frozenset({"http", "https", "mailto"})


def sanitize_html(html: str) -> str:
    """Sanitize untrusted HTML with a strict allowlist.

    Strips dangerous markup and drops any URI scheme not in ALLOWED_URI_SCHEMES
    (e.g. javascript:, file:, vbscript:), preventing scheme-based HTML injection.
    """
    import bleach

    return bleach.clean(
        html or "",
        tags=ALLOWED_HTML_TAGS,
        attributes=ALLOWED_HTML_ATTRIBUTES,
        protocols=ALLOWED_URI_SCHEMES,
        strip=True,
    )


def render_safe_markdown(text: str, extensions: Optional[List[str]] = None) -> str:
    """Render Markdown to HTML and sanitize the output with a strict allowlist.

    Always sanitize after conversion so that autolinks or raw HTML injected via
    markdown (e.g. <javascript://...>, <file://...>) cannot survive into the
    rendered HTML/PDF/template output.
    """
    import markdown

    md = markdown.Markdown(extensions=extensions or ["fenced_code", "tables", "admonition", "nl2br"])
    return sanitize_html(md.convert(text or ""))
