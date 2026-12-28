"""Start one protected local browser session."""

import asyncio
import secrets
import socket
import sys
import time
import webbrowser
from threading import Thread

import uvicorn

from vulnscribe.security.session import create_session

HOST = "127.0.0.1"


def paired_app(app, port, code):
    protected, token = create_session(
        app, {"scan.code", "scan.http", "report.markdown"}, lifetime=900, browser=True
    )
    host = f"{HOST}:{port}".encode()
    deadline = time.monotonic() + 120
    remaining = 5

    async def gateway(scope, receive, send):
        nonlocal remaining
        if scope["type"] != "http":
            return await protected(scope, receive, send)

        def values(name):
            return [v for k, v in scope["headers"] if k.lower() == name]

        async def reply(status, body=b""):
            await send({
                "type": "http.response.start", "status": status,
                "headers": [(b"cache-control", b"no-store"),
                            (b"content-type", b"text/plain"),
                            (b"x-content-type-options", b"nosniff")],
            })
            await send({"type": "http.response.body", "body": body})

        if values(b"host") != [host]:
            return await reply(403)
        if scope["path"] == "/session/pair":
            if (
                scope["method"] != "POST"
                or values(b"origin") != [b"http://" + host]
                or scope.get("query_string")
                or not remaining
                or time.monotonic() >= deadline
            ):
                return await reply(403)
            supplied = values(b"x-vulnscribe-code")
            remaining -= 1
            if len(supplied) != 1 or not secrets.compare_digest(supplied[0], code.encode()):
                return await reply(403)
            remaining = 0
            return await reply(200, token.encode())

        async def forward(message):
            if scope["path"] == "/health" and message["type"] == "http.response.start":
                message = dict(message)
                message["headers"] = [*message["headers"], (b"x-vulnscribe-pair", b"required")]
            await send(message)

        await protected(scope, receive, forward)

    return gateway


async def serve(app, sock, show):
    port = sock.getsockname()[1]
    code = secrets.token_hex(6)
    config = uvicorn.Config(
        paired_app(app, port, code), host=HOST, port=port, proxy_headers=False,
        access_log=False, limit_concurrency=16, ws="none", log_level="warning",
        timeout_graceful_shutdown=5,
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        while not server.started:
            if task.done():
                await task
                raise RuntimeError("Local server failed to start")
            await asyncio.sleep(0.05)
        show(f"http://{HOST}:{port}/", code)
        await asyncio.wait({task}, timeout=900)
    finally:
        server.should_exit = True
        await task


def open_browser(url, code):
    print(f"Open {url} and enter this one-time code within two minutes: {code}", flush=True)
    print("Session lasts up to 15 minutes. Press Ctrl+C to stop.")
    Thread(target=webbrowser.open, args=(url,), daemon=True).start()


def main():
    if not sys.stdout.isatty():
        raise SystemExit("Start VulnScribe in an interactive terminal without output redirection.")
    from vulnscribe.api.main import app

    with socket.socket() as sock:
        sock.bind((HOST, 0))
        try:
            asyncio.run(serve(app, sock, open_browser))
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
