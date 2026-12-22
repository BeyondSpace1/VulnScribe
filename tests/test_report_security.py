from fastapi.testclient import TestClient

from vulnscribe.api.main import app
from vulnscribe.security.redaction import redact_evidence

client = TestClient(app, base_url="http://localhost")


def test_recognized_evidence_is_masked():
    text = "Authorization: Bearer SYNTHETIC_MARKER\npassword = 'SYNTHETIC_MARKER'"
    assert "SYNTHETIC_MARKER" not in redact_evidence(text)
    assert redact_evidence(text).count("[REDACTED]") == 2


def test_export_does_not_trust_client_origin():
    response = client.post(
        "/api/v1/scans/code",
        json={"filename": "sample.py", "source": "eval(value)", "language": "python"},
    )
    assert response.status_code == 200
    result = response.json()
    assert result["origin"] == "engine_generated"
    result["findings"][0]["evidence"] = "Cookie: SYNTHETIC_MARKER"
    exported = client.post("/api/v1/reports/markdown", json=result)
    assert exported.status_code == 200
    assert "client\\_supplied" in exported.text
    assert "Not independently verified" in exported.text
    assert "SYNTHETIC_MARKER" not in exported.text


def test_folded_sensitive_header_masked():
    text = "Authorization: Bearer SYNTHETIC_FIRST\r\n SYNTHETIC_SECOND\r\nOther: ok"
    masked = redact_evidence(text)
    assert "SYNTHETIC_" not in masked
    assert "Other: ok" in masked


def test_credential_value_withheld_from_scan():
    response = client.post(
        "/api/v1/scans/code",
        json={"language": "python", "source": 'api_key = "SYNTHETIC_ONLY_12345"'},
    )
    assert response.status_code == 200
    assert "VS-PY-004" in response.text
    assert "SYNTHETIC_ONLY_12345" not in response.text


def test_imported_report_cannot_assert_verified_findings_or_arbitrary_counts():
    result = client.post(
        "/api/v1/scans/code", json={"source": "eval(value)", "language": "python"}
    ).json()
    result["summary"] = {"HIGH": 999, "LOW": -2}
    result["findings"][0]["validation_status"] = "SYNTHETIC_CONFIRMED"
    response = client.post("/api/v1/reports/markdown", json=result)
    assert response.status_code == 200
    assert "| HIGH | 1 |" in response.text
    assert "| LOW | 0 |" in response.text
    assert "needs\\_review" in response.text
    assert "SYNTHETIC_CONFIRMED" not in response.text


def test_imported_report_candidate_limit():
    result = client.post(
        "/api/v1/scans/code", json={"source": "eval(value)", "language": "python"}
    ).json()
    result["findings"] *= 201
    assert client.post("/api/v1/reports/markdown", json=result).status_code == 422
