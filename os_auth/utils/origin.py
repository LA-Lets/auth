from urllib.parse import urlsplit

from fastapi import HTTPException, Request

from os_auth.core.config import ALLOWED_ORIGINS


def require_trusted_origin(request: Request) -> None:
    """Reject cookie-authenticated requests started by another website.

    Browsers attach Origin to cross-site POSTs and page scripts cannot change it, so a
    request without one comes from a non-browser client or from this site. Sec-Fetch-Site
    catches any remaining cross-site request.
    """
    origin = request.headers.get("origin")
    if origin is None:
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise HTTPException(403, "Untrusted request origin")
        return
    if origin in ALLOWED_ORIGINS:
        return
    host = request.headers.get("host")
    if host and urlsplit(origin).netloc.lower() == host.lower():
        return
    raise HTTPException(403, "Untrusted request origin")
