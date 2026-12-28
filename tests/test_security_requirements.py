"""Check Phase 1.4 design traceability, not implementation or release readiness."""

import json
import re
from pathlib import Path

REGISTER = Path(__file__).resolve().parents[1] / "docs" / "SECURITY_REQUIREMENTS.json"


def load_register():
    return json.loads(REGISTER.read_text(encoding="utf-8"))


def test_register_schema_and_public_classification():
    data = load_register()
    assert type(data["schema"]) is int and data["schema"] == 1
    assert data["classification"] == "public-design"
    assert re.fullmatch(r"[0-9a-f]{40}", data["baseline"])
    assert data["boundaries"] == [f"B{index}" for index in range(1, 7)]


def test_threats_cover_stride_and_boundaries():
    data = load_register()
    threats = data["threats"]
    ids = [threat["id"] for threat in threats]
    assert len(ids) == len(set(ids))
    assert len(ids) >= 12
    assert all(re.fullmatch(r"T-\d{2}", item) for item in ids)
    assert {threat["stride"] for threat in threats} == set("STRIDE")
    assert {threat["boundary"] for threat in threats} == set(data["boundaries"])
    assert all(threat["scenario"].strip() and threat["mitigation"].strip() for threat in threats)


def test_control_traceability_and_no_unsubstantiated_verification():
    data = load_register()
    controls = data["controls"]
    ids = [control["id"] for control in controls]
    threats = {threat["id"] for threat in data["threats"]}
    assert len(ids) == len(set(ids))
    assert len(ids) >= 18
    assert all(re.fullmatch(r"ZT-\d{3}", item) for item in ids)
    for control in controls:
        assert control["profile"] in {"local", "release", "shared", "research"}
        # This initial design register has no independently verified controls.
        assert control["status"] in {"PARTIAL", "PLANNED", "BLOCKED"}
        assert control["threats"] and set(control["threats"]) <= threats
        assert len(control["threats"]) == len(set(control["threats"]))
        assert control["title"].strip()
        assert control["baseline"].strip()
        assert control["acceptance"].strip()
        assert re.fullmatch(r"1\.[3-9][A-Z]?", control["phase"])
    assert {item for control in controls for item in control["threats"]} == threats


def test_release_native_security_remains_blocked_in_design():
    controls = {control["id"]: control for control in load_register()["controls"]}
    assert controls["ZT-008"]["profile"] == "release"
    assert controls["ZT-008"]["status"] == "BLOCKED"
    assert "PR #17" in controls["ZT-008"]["baseline"]
