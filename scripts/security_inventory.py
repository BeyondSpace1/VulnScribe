"""Inventory an installed environment without exporting paths or credentials."""

import argparse
import json
import re
from importlib.metadata import distributions
from pathlib import Path

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]*")


def canonical_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError("Invalid distribution name")
    return re.sub(r"[-_.]+", "-", name).lower()


def package_pair(name: str, version: str) -> tuple[str, str]:
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("Invalid distribution version")
    return canonical_name(name), version


def inventory(packages) -> list[str]:
    """Return exact public dependency versions, excluding only the first-party app."""
    resolved = {}
    for name, version in packages:
        name, version = package_pair(name, version)
        if name in resolved:
            raise ValueError("Duplicate distribution")
        resolved[name] = version
    if "vulnscribe" not in resolved:
        raise ValueError("VulnScribe is not installed")
    del resolved["vulnscribe"]
    if not resolved:
        raise ValueError("No dependency inventory")
    return [f"{name}=={resolved[name]}" for name in sorted(resolved)]


def verify_sbom(requirements: list[str], sbom: dict) -> None:
    """Reject incomplete or inconsistent CycloneDX evidence."""
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("specVersion"):
        raise ValueError("Expected CycloneDX SBOM")
    expected = {package_pair(*line.split("==", 1)) for line in requirements}
    components = [
        package_pair(component["name"], component["version"])
        for component in sbom.get("components", [])
    ]
    if not expected or len(components) != len(expected) or set(components) != expected:
        raise ValueError("SBOM does not match resolved inventory")
    if sbom.get("vulnerabilities"):
        raise ValueError("SBOM contains known vulnerabilities")


def affected_packages(sbom: dict) -> list[str]:
    """Return only public resolved package/version pairs, never advisory details."""
    components = {
        component["bom-ref"]: package_pair(component["name"], component["version"])
        for component in sbom.get("components", [])
    }
    affected = set()
    for vulnerability in sbom.get("vulnerabilities", []):
        for target in vulnerability.get("affects", []):
            if target.get("ref") in components:
                affected.add(components[target["ref"]])
    return [f"{name}=={version}" for name, version in sorted(affected)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("requirements", type=Path)
    parser.add_argument("--verify-sbom", type=Path)
    parser.add_argument("--failed-sbom", type=Path)
    args = parser.parse_args()
    if args.failed_sbom is not None:
        if not args.failed_sbom.is_file():
            print("Audit evidence unavailable; review the audit step failure")
            return
        result = json.loads(args.failed_sbom.read_text(encoding="utf-8"))
        print("Affected public distributions: " + ", ".join(affected_packages(result)))
        return
    if args.verify_sbom is not None:
        verify_sbom(
            args.requirements.read_text(encoding="utf-8").splitlines(),
            json.loads(args.verify_sbom.read_text(encoding="utf-8")),
        )
        print("CycloneDX inventory verified")
        return

    packages = ((item.metadata["Name"], item.version) for item in distributions())
    requirements = inventory(packages)
    args.requirements.write_text("\n".join(requirements) + "\n", encoding="utf-8")
    print(f"Inventoried {len(requirements)} third-party distributions")


if __name__ == "__main__":
    main()
