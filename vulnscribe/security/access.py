"""Local HTTP access policy; not an authentication mechanism."""

import re

from starlette.responses import JSONResponse

_LOCAL_HOST = re.compile(rb"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", re.IGNORECASE)


class LocalAccessMiddleware:
    """Require a local authority and matching browser origin when present."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = scope.get("headers", [])
        hosts = [value for key, value in headers if key.lower() == b"host"]
        origins = [value for key, value in headers if key.lower() == b"origin"]
        allowed = len(hosts) == 1 and _LOCAL_HOST.fullmatch(hosts[0])
        if allowed:
            authority = hosts[0].rsplit(b"]", 1)[-1] if hosts[0].startswith(b"[") else hosts[0]
            if b":" in authority:
                allowed = 1 <= int(authority.rsplit(b":", 1)[1]) <= 65535
        if allowed and origins:
            scheme = scope.get("scheme", "http")
            allowed = (
                scheme in {"http", "https"}
                and len(origins) == 1
                and origins[0].lower() == scheme.encode() + b"://" + hosts[0].lower()
            )
        fetch_sites = [value for key, value in headers if key.lower() == b"sec-fetch-site"]
        if fetch_sites and (
            len(fetch_sites) != 1 or fetch_sites[0] not in {b"same-origin", b"none"}
        ):
            allowed = False
        if not allowed:
            response = JSONResponse(
                {"detail": "Local access policy rejected request"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
