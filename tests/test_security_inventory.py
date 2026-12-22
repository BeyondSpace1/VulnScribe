import pytest

from scripts.security_inventory import affected_packages, inventory, verify_sbom


def test_inventory_excludes_only_first_party_and_sorts_normalized_names():
    assert inventory([
        ("Zeta_Pkg", "1.0"),
        ("VulnScribe", "0.2.0a2"),
        ("alpha.pkg", "2.0"),
        ("pip", "25.0"),
    ]) == ["alpha-pkg==2.0", "pip==25.0", "zeta-pkg==1.0"]


@pytest.mark.parametrize("packages", [
    [("alpha", "1.0")],
    [("VulnScribe", "0.2.0a2")],
    [("VulnScribe", "0.2.0a2"), ("alpha", "1.0"), ("Alpha", "2.0")],
    [("VulnScribe", "0.2.0a2"), ("alpha\n--index-url", "1.0")],
    [("VulnScribe", "0.2.0a2"), ("alpha", "1.0\n-r other.txt")],
])
def test_inventory_rejects_invalid_or_incomplete_metadata(packages):
    with pytest.raises(ValueError):
        inventory(packages)


def test_sbom_requires_all_resolved_dependencies():
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "Alpha", "version": "1.0"}],
    }
    verify_sbom(["alpha==1.0"], sbom)
    with pytest.raises(ValueError):
        verify_sbom(["alpha==1.0", "beta==1.0"], sbom)
    sbom["vulnerabilities"] = [{"id": "SYNTHETIC-ADVISORY"}]
    with pytest.raises(ValueError):
        verify_sbom(["alpha==1.0"], sbom)


def test_failed_audit_diagnostic_excludes_advisory_details():
    sbom = {
        "components": [{"bom-ref": "one", "name": "Public_Package", "version": "1.0"}],
        "vulnerabilities": [{
            "id": "SYNTHETIC-SECRET",
            "description": "Private details",
            "affects": [{"ref": "one"}, {"ref": "one"}],
        }],
    }
    assert affected_packages(sbom) == ["public-package==1.0"]
