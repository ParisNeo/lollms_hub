
"""Starlette template-response compatibility shim.

Starlette 1.0 removed the legacy ``TemplateResponse(name, context)`` call
signature in favour of ``TemplateResponse(request, name, context)``. The
codebase still uses the legacy form in ~40 call sites, which raises a confusing
``TypeError`` deep inside Jinja2's cache when the repo runs on Starlette 1.x.

``install_template_response_compat()`` wraps ``Jinja2Templates.TemplateResponse``
so that BOTH signatures work, without touching every route. It is a no-op on
Starlette versions that already accept the legacy form.
"""

from __future__ import annotations

import inspect
from typing import Any


def install_template_response_compat() -> None:
    """Patch ``Jinja2Templates.TemplateResponse`` to accept both signatures."""
    from fastapi.templating import Jinja2Templates

    if getattr(Jinja2Templates.TemplateResponse, "_lollms_compat", False):
        return  # already patched

    original = Jinja2Templates.TemplateResponse

    def TemplateResponse(self, *args: Any, **kwargs: Any):  # noqa: N802
        # New signature: TemplateResponse(request, name, context=...)
        if args and not isinstance(args[0], str):
            return original(self, *args, **kwargs)

        # Legacy signature: TemplateResponse(name, context_dict)
        request = None
        name = args[0] if args else kwargs.pop("name", None)
        rest = list(args[1:])

        context = rest[0] if rest else kwargs.pop("context", None)
        if isinstance(context, dict):
            request = context.get("request")
            rest = rest[1:]

        if request is None:
            # No request available — fall back to the original call so the
            # caller gets a meaningful error rather than a silent wrong result.
            return original(self, *args, **kwargs)

        return original(self, request, name, context, *rest, **kwargs)

    TemplateResponse._lollms_compat = True  # type: ignore[attr-defined]
    Jinja2Templates.TemplateResponse = TemplateResponse  # type: ignore[assignment]
