"""Single-session ASGI adapter for a trusted local launcher."""

import hashlib
import secrets
import time
from threading import Event

_ACTIONS = {
    "/api/v1/scans/code": "scan.code",
    "/api/v1/scans/http": "scan.http",
    "/api/v1/reports/markdown": "report.markdown",
}


def create_session(app, capabilities, *, lifetime=300, browser=False):
    """Return a protected ASGI callable and its one-time-issued bearer credential."""
    if type(browser) is not bool:
        raise ValueError("Expected a boolean browser flag")
    grants = frozenset(capabilities)
    if not grants or not grants.issubset(_ACTIONS.values()):
        raise ValueError("Expected known capabilities")
    if type(lifetime) is not int or not 1 <= lifetime <= 900:
        raise ValueError("Expected a lifetime of 1 to 900 seconds")
    credential = secrets.token_urlsafe(32)
    digest = hashlib.sha256(credential.encode("ascii")).digest()
    revoked = Event()
    expires = time.monotonic() + lifetime

    async def protected(scope, receive, send):
        if scope["type"] == "lifespan":
            await app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            raise ValueError("Unsupported protocol")

        headers = scope.get("headers", ())
        if (
            browser
            and scope.get("method") == "GET"
            and not scope.get("root_path")
            and scope.get("path") in {"/", "/health", "/static/app.css", "/static/app.js"}
        ):
            async def send_public(message):
                if message["type"] == "http.response.start" and scope["path"] == "/health":
                    message = {**message, "headers": [
                        *message.get("headers", []), (b"x-vulnscribe-session", b"required")
                    ]}
                await send(message)

            public = [(k, v) for k, v in headers if k.lower() != b"authorization"]
            await app({**scope, "headers": public}, receive, send_public)
            return

        auth = [v for k, v in headers if k.lower() == b"authorization"]
        status = 401
        response_headers = [(b"cache-control", b"no-store")]
        if (
            len(auth) == 1
            and auth[0].startswith(b"Bearer ")
            and len(auth[0]) == 50
            and secrets.compare_digest(hashlib.sha256(auth[0][7:]).digest(), digest)
            and not revoked.is_set()
            and time.monotonic() < expires
        ):
            if (
                browser
                and scope.get("method") == "POST"
                and scope.get("path") == "/session/revoke"
                and not scope.get("root_path")
                and not scope.get("query_string")
            ):
                revoked.set()
                await send({
                    "type": "http.response.start", "status": 204, "headers": response_headers
                })
                await send({"type": "http.response.body", "body": b""})
                return
            if (
                scope.get("method") == "POST"
                and not scope.get("root_path")
                and _ACTIONS.get(scope.get("path")) in grants
            ):
                clean = [(k, v) for k, v in headers if k.lower() != b"authorization"]
                await app({**scope, "headers": clean}, receive, send)
                return
            status = 403
        else:
            response_headers.append((b"www-authenticate", b"Bearer"))
        await send({"type": "http.response.start", "status": status, "headers": response_headers})
        await send({"type": "http.response.body", "body": b""})

    return protected, credential
