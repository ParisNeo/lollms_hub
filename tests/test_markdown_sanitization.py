
"""Validation tests for GHSA-v39w-2cj5-mfrq.

Untrusted Markdown rendered without post-sanitization could inject
javascript:/file:/vbscript: links (CWE-79) via angle-bracket autolinks /
raw HTML. These tests assert the exploit is blocked at the rendering sink.
"""

import re

import pytest

from app.core.security import render_safe_markdown, sanitize_html


# Payloads reflecting the reported attack (autolinks + raw HTML links + img src).
EXPLOIT_PAYLOADS = [
    "<javascript://%0aalert(1)>",
    "<javascript:alert(1)>",
    "<file:///etc/passwd>",
    "<vbscript:msgbox(1)>",
    '<a href="javascript:alert(1)">x</a>',
    '<img src="file:///etc/passwd">',
    "[click](javascript:alert(1))",
]


DANGEROUS_SCHEME_ATTR = re.compile(
    r'(?:href|src)\s*=\s*["\']?\s*(?:javascript|file|vbscript):', re.IGNORECASE
)


@pytest.mark.parametrize("payload", EXPLOIT_PAYLOADS)
def test_exploit_payload_scheme_is_stripped(payload):
    """No href/src attribute may carry a javascript:/file:/vbscript: URI.

    The scheme text may still appear as harmless *link text*, but it must never
    remain in a clickable/navigable URL attribute after sanitization.
    """
    out = render_safe_markdown(payload)
    assert not DANGEROUS_SCHEME_ATTR.search(out), f"dangerous URI survived: {out}"
    lowered = out.lower()
    if "<a" in lowered:
        # Any anchor that remains must not have a dangerous href.
        for href in re.findall(r'href\s*=\s*"([^"]*)"', lowered):
            assert not href.startswith(("javascript:", "file:", "vbscript:"))



def test_sanitize_html_drops_dangerous_anchor_href():
    """A rendered anchor with a javascript: href must lose the href."""
    html = '<p><a href="javascript:alert(1)">click</a></p>'
    out = sanitize_html(html)
    assert "javascript:" not in out.lower()


def test_sanitize_html_allows_safe_links():
    """Legitimate http/https/mailto links must be preserved."""
    html = '<a href="https://example.com">ok</a><a href="mailto:a@b.com">m</a>'
    out = sanitize_html(html)
    assert "https://example.com" in out
    assert "mailto:a@b.com" in out


def test_safe_markdown_keeps_benign_formatting():
    """Normal Markdown features must still render to HTML."""
    out = render_safe_markdown("## Title\n\n**bold** and `code`\n\n| a | b |\n|---|---|\n| 1 | 2 |")
    assert "<h2" in out
    assert "<strong" in out
    assert "<table" in out


def test_sanitize_removes_script_tags():
    """Raw <script> tags in Markdown/HTML must be stripped."""
    out = render_safe_markdown("<script>alert(1)</script>hello")
    assert "<script" not in out.lower()
