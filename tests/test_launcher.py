from unittest.mock import patch

from fastapi.testclient import TestClient

from vulnscribe.api.main import app
from vulnscribe.launcher import paired_app

URL = "http://127.0.0.1:45678"
PAIR = {"origin": URL, "x-vulnscribe-code": "012345abcdef"}


def client():
    return TestClient(paired_app(app, 45678, PAIR["x-vulnscribe-code"]), base_url=URL)


def test_launcher_pairing():
    browser = client()
    assert browser.get("/health").headers["x-vulnscribe-pair"] == "required"
    assert browser.get("/", headers={"host": "localhost"}).status_code == 403
    assert browser.post("/api/v1/scans/code", json={}).status_code == 401
    for headers in ({}, {**PAIR, "origin": "null"}, {**PAIR, "x-vulnscribe-code": "wrong"}):
        assert browser.post("/session/pair", headers=headers).status_code == 403
    response = browser.post("/session/pair", headers=PAIR)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert browser.post("/session/pair", headers=PAIR).status_code == 403
    browser.headers["Authorization"] = "Bearer " + response.text
    body = {"filename": "sample.py", "language": "python", "source": "x = 1"}
    assert browser.post("/api/v1/scans/code", json=body).status_code == 200


def test_launcher_lockout_and_expiry():
    browser = client()
    for _ in range(5):
        assert browser.post("/session/pair", headers={"origin": URL}).status_code == 403
    assert browser.post("/session/pair", headers=PAIR).status_code == 403
    fresh = client()
    with patch("vulnscribe.launcher.time") as clock:
        clock.monotonic.return_value = float("inf")
        assert fresh.post("/session/pair", headers=PAIR).status_code == 403
