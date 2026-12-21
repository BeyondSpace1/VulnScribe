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
