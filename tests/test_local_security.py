import pytest
from fastapi.testclient import TestClient

from vulnscribe.api.main import app

client = TestClient(app, base_url="http://localhost:8000")


@pytest.mark.parametrize("host", ["example.invalid", "localhost.example.invalid", "127.0.0.2"])
def test_nonlocal_host_rejected(host):
    assert client.get("/health", headers={"Host": host}).status_code == 403


@pytest.mark.parametrize("origin", ["null", "http://example.invalid", "http://localhost:9000"])
def test_untrusted_origin_rejected(origin):
    response = client.post("/api/v1/scans/code", headers={"Origin": origin}, json={})
    assert response.status_code == 403


def test_matching_origin_accepted():
    response = client.post(
        "/api/v1/scans/code",
        headers={"Origin": "http://localhost:8000"},
        json={"filename": "sample.py", "source": "x = 1", "language": "python"},
    )
    assert response.status_code == 200


def test_validation_does_not_echo_input():
    response = client.post(
        "/api/v1/scans/http",
        json={"transport_scheme": "SYNTHETIC_PRIVATE_MARKER", "raw_response": "sample"},
    )
    assert response.status_code == 422
    assert "SYNTHETIC_PRIVATE_MARKER" not in response.text


def test_duplicate_host_rejected():
    response = client.get("/health", headers=[("Host", "localhost"), ("Host", "localhost")])
    assert response.status_code == 403


@pytest.mark.parametrize("host", ["localhost:0", "localhost:65536", "[::1]:99999"])
def test_invalid_local_port_rejected(host):
    assert client.get("/health", headers={"Host": host}).status_code == 403


def test_cross_site_fetch_rejected():
    assert client.get("/health", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_scan_response_not_cacheable():
    response = client.post("/api/v1/scans/code", json={"source": "x = 1"})
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"


def test_same_site_but_not_same_origin_rejected():
    assert client.get("/health", headers={"Sec-Fetch-Site": "same-site"}).status_code == 403


def test_api_requires_explicit_json_content_type():
    response = client.post("/api/v1/scans/code", content=b'{"source":"x = 1"}')
    assert response.status_code == 415


def test_ambiguous_request_framing_rejected():
    response = client.post(
        "/api/v1/scans/code",
        content=b'{"source":"x = 1"}',
        headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked", "Content-Length": "18"},
    )
    assert response.status_code == 400


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_remote_asset_api_documentation_disabled(path):
    assert client.get(path).status_code == 404
    assert client.get("/openapi.json").status_code == 200


def test_static_assets_receive_privacy_headers():
    response = client.get("/static/app.js")
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_excessive_source_line_rejected():
    response = client.post("/api/v1/scans/code", json={"source": "#" + "x" * 8192})
    assert response.status_code == 413


def test_excessive_candidate_count_rejected():
    response = client.post(
        "/api/v1/scans/code",
        json={"source": "eval(synthetic_value)\n" * 201, "language": "python"},
    )
    assert response.status_code == 413
    assert "findings" not in response.json()
