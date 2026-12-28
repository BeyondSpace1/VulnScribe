import asyncio
import unittest
from unittest.mock import patch

from vulnscribe.security.session import create_session


async def downstream(scope, receive, send):
    assert all(k.lower() != b"authorization" for k, _ in scope["headers"])
    await send({"status": 204})


def request(app, token=None, path="/api/v1/scans/code", extra=(), **changes):
    headers = [(b"host", b"localhost"), (b"x-role", b"admin"), *extra]
    if token:
        headers.append((b"authorization", b"Bearer " + token.encode()))
    scope = {"type": "http", "path": path, "method": "POST", "headers": headers}
    messages = []

    async def send(message):
        messages.append(message)

    async def receive():
        raise AssertionError("Unexpected body read")

    asyncio.run(app({**scope, **changes}, receive, send))
    return messages[0]["status"]


class SessionTests(unittest.TestCase):
    def test_credentials(self):
        app, token = create_session(downstream, ["scan.code"])
        _, other = create_session(downstream, ["scan.code"])
        for invalid in (None, other, "invalid"):
            self.assertEqual(request(app, invalid), 401)
        duplicate = [(b"Authorization", b"Bearer " + token.encode())]
        self.assertEqual(request(app, token, extra=duplicate), 401)
        self.assertEqual(request(app, token), 204)

    def test_capabilities(self):
        routes = {
            "scan.code": "/api/v1/scans/code",
            "scan.http": "/api/v1/scans/http",
            "report.markdown": "/api/v1/reports/markdown",
        }
        for grant, granted_path in routes.items():
            grants = [grant]
            app, token = create_session(downstream, grants)
            grants.extend(routes)
            for action, path in routes.items():
                self.assertEqual(request(app, token, path), 204 if action == grant else 403)
            self.assertEqual(request(app, token, "/unknown"), 403)
            self.assertEqual(request(app, token, granted_path, method="GET"), 403)
            self.assertEqual(request(app, token, granted_path, root_path="/api"), 403)

    def test_expiry(self):
        app, token = create_session(downstream, ["scan.code"], lifetime=1)
        with patch("vulnscribe.security.session.time") as clock:
            clock.monotonic.return_value = float("inf")
            self.assertEqual(request(app, token), 401)

    def test_invalid_configuration(self):
        for grants in ([], ["admin"], ["scan.code", "*"]):
            with self.assertRaises(ValueError):
                create_session(downstream, grants)
        for lifetime in (0, True, 901, float("nan")):
            with self.assertRaises(ValueError):
                create_session(downstream, ["scan.code"], lifetime=lifetime)


def test_protected_api():
    from fastapi.testclient import TestClient

    from vulnscribe.api.main import app

    protected, token = create_session(app, ["scan.code"])
    client = TestClient(protected, base_url="http://localhost")
    path = "/api/v1/scans/code"
    assert client.post(path, content=b"invalid").status_code == 401
    client.headers["Authorization"] = "Bearer " + token
    body = {"filename": "sample.py", "language": "python", "source": "x = 1"}
    assert client.post(path, json=body).status_code == 200
    assert client.post("/api/v1/scans/http", json={}).status_code == 403
    assert client.post(path, json=body, headers={"host": "example.invalid"}).status_code == 403


def test_browser_session_limits_public_access():
    from fastapi.testclient import TestClient

    from vulnscribe.api.main import app

    wrapped, token = create_session(app, ["scan.code"], browser=True)
    client = TestClient(wrapped, base_url="http://localhost")
    assert client.get("/health").headers["x-vulnscribe-session"] == "required"
    assert "session-token" in client.get("/").text
    for path in ("/static/app.js", "/static/app.css"):
        assert client.get(path).status_code == 200
    for path in ("/static/index.html", "/openapi.json", "/api/v1/scans/code"):
        assert client.get(path).status_code == 401
    assert client.get("/", headers={"host": "example.invalid"}).status_code == 403
    assert client.post("/api/v1/scans/code", content=b"invalid").status_code == 401
    client.headers["Authorization"] = "Bearer " + token
    body = {"filename": "sample.py", "language": "python", "source": "x = 1"}
    assert client.post("/api/v1/scans/code", json=body).status_code == 200
    assert client.post("/api/v1/reports/markdown", json={}).status_code == 403
    assert client.post("/api/v1/scans/http", json={}).status_code == 403
    assert client.get("/static/index.html").status_code == 403
    api, _ = create_session(app, ["scan.code"])
    assert TestClient(api, base_url="http://localhost").get("/").status_code == 401
