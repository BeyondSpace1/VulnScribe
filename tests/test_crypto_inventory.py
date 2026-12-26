"""First crypto inventory consistency checks, not an advisory or provider audit."""

import json
import re
import ssl
from pathlib import Path

from scripts.crypto_inventory import collect, package_version

INVENTORY = Path(__file__).resolve().parents[1] / "docs" / "CRYPTO_INVENTORY.json"


def test_inventory_has_reviewable_scoped_records():
    data = json.loads(INVENTORY.read_text(encoding="utf-8"))
    assert data["schema"] == 1
    assert data["classification"] == "public-design"
    items = data["items"]
    ids = [item["id"] for item in items]
    assert len(ids) == len(set(ids)) and len(ids) >= 8
    for item in items:
        assert re.fullmatch(r"CI-\d{3}", item["id"])
        assert item["status"] in {
            "Observed declaration", "Capability only", "Not implemented",
            "Blocked separate PR", "Planned",
        }
        for field in (
            "algorithm", "purpose", "provider", "evidence",
            "key_lifecycle", "data_lifetime", "migration_constraint",
        ):
            assert isinstance(item[field], str) and item[field].strip()
    provenance = next(item for item in items if item["id"] == "CI-006")
    assert provenance["status"] == "Blocked separate PR"
    assert provenance["evidence"].endswith("/issues/19")


def test_runtime_observation_reports_actual_values_without_approval():
    data = collect()
    assert set(data) == {"schema", "kind", "python", "openssl", "packages", "assurance"}
    assert data["openssl"] == {
        "display_version": ssl.OPENSSL_VERSION,
        "version_info": list(ssl.OPENSSL_VERSION_INFO),
        "version_number": ssl.OPENSSL_VERSION_NUMBER,
    }
    assert set(data["packages"]) == {"pip", "uvicorn", "vulnscribe"}
    assert "observation only" in data["assurance"]
    assert "approved" not in data
    assert json.loads(json.dumps(data)) == data


def test_unknown_distribution_is_explicitly_unavailable():
    assert package_version("vulnscribe-nonexistent-synthetic-test-distribution-9c83") is None
