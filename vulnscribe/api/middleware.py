"""Bound local HTTP admission and request-body buffering."""

import asyncio
from threading import BoundedSemaphore

from starlette.responses import JSONResponse


class RequestBodyLimitMiddleware:
    """Bound in-flight HTTP requests, body bytes and body-receive time."""

    def __init__(
        self, app, max_body_size: int = 1_048_576,
        max_in_flight: int = 8, body_timeout: float = 10.0,
    ):
        if max_body_size <= 0 or max_in_flight <= 0 or body_timeout <= 0:
            raise ValueError("Request limits must be positive")
        self.app = app
        self.max_body_size = max_body_size
        self.body_timeout = body_timeout
        self._slots = BoundedSemaphore(max_in_flight)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if not self._slots.acquire(blocking=False):
            await self._reject(scope, receive, send, 503, "Request capacity unavailable")
            return
        try:
            await self._handle(scope, receive, send)
        finally:
            self._slots.release()

    async def _handle(self, scope, receive, send):
        headers = scope.get("headers", [])
        content_lengths = [v for k, v in headers if k.lower() == b"content-length"]
        transfer_encodings = [v for k, v in headers if k.lower() == b"transfer-encoding"]
        if transfer_encodings and (
            content_lengths or len(transfer_encodings) != 1
            or transfer_encodings[0].lower() != b"chunked"
        ):
            await self._reject(scope, receive, send, 400, "Invalid request framing")
            return
        if len(content_lengths) > 1:
            await self._reject(scope, receive, send, 400, "Invalid Content-Length header")
            return

        declared_size = None
        if content_lengths:
            raw = content_lengths[0]
            if not raw.isdigit() or len(raw) > 20:
                await self._reject(scope, receive, send, 400, "Invalid Content-Length header")
                return
            declared_size = int(raw)
            if declared_size > self.max_body_size:
                await self._reject(scope, receive, send, 413, "Request body too large")
                return

        if scope.get("method") == "POST" and scope.get("path", "").startswith("/api/"):
            types = [v for k, v in headers if k.lower() == b"content-type"]
            if len(types) != 1 or types[0].split(b";", 1)[0].strip().lower() != b"application/json":
                await self._reject(scope, receive, send, 415, "Expected application/json")
                return

        body = bytearray()
        try:
            async with asyncio.timeout(self.body_timeout):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    if message["type"] != "http.request":
                        continue
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > self.max_body_size:
                        await self._reject(scope, receive, send, 413, "Request body too large")
                        return
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await self._reject(scope, receive, send, 408, "Request body receive timed out")
            return

        if declared_size is not None and len(body) != declared_size:
            await self._reject(scope, receive, send, 400, "Invalid Content-Length header")
            return
        body_bytes = bytes(body)
        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(scope, receive, send, status_code, detail):
        response = JSONResponse(status_code=status_code, content={"detail": detail})
        await response(scope, receive, send)
