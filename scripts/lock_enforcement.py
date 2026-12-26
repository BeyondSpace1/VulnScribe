"""Validate checked-in wheel locks and enforce the installed dependency inventory."""

import argparse
import re
import sysconfig
import tomllib
from importlib.metadata import distributions
from pathlib import Path

from scripts.dependency_lock import installed_packages, verify_replay
from scripts.security_inventory import package_pair

_LINE = re.compile(r"([a-z0-9][a-z0-9-]*)==([A-Za-z0-9.!+_-]+) --hash=sha256:([0-9a-f]{64})")


def read_lock(path: Path) -> dict[str, tuple[str, str]]:
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _LINE.fullmatch(line)
        if not match:
            raise ValueError("Lock must contain exact wheel versions and SHA-256 hashes")
        name, version = package_pair(*match.groups()[:2])
        if name in entries or name == "vulnscribe":
            raise ValueError("Duplicate or first-party package in lock")
        entries[name] = (version, match.group(3))
    if not entries:
        raise ValueError("Lock is empty")
    return entries


def combine(paths: list[Path]) -> dict[str, tuple[str, str]]:
    entries = {}
    for path in paths:
        for name, value in read_lock(path).items():
            if name in entries and entries[name] != value:
                raise ValueError("Inconsistent lock version or hash")
            entries[name] = value
    if not entries:
        raise ValueError("No lock entries")
    return entries


def require_inventory(entries, packages, app: bool = False) -> None:
    actual = []
    app_count = 0
    for name, version in packages:
        name, version = package_pair(name, version)
        if name == "vulnscribe" and app:
            app_count += 1
        else:
            actual.append((name, version))
    if app and app_count != 1:
        raise ValueError("Expected one installed VulnScribe distribution")
    verify_replay({name: value[0] for name, value in entries.items()}, actual)


def verify_declared_dependencies(scope: str, project: Path) -> None:
    """Check requested dependencies and active extras without installing anything."""
    from packaging.requirements import Requirement

    paths = sysconfig.get_paths()
    packages = {}
    for dist in distributions(path=sorted({paths["purelib"], paths["platlib"]})):
        name, _ = package_pair(dist.metadata["Name"], dist.version)
        if name in packages:
            raise ValueError("Duplicate installed metadata")
        packages[name] = dist
    config = tomllib.loads(project.read_text(encoding="utf-8"))
    pending = list(config["build-system"]["requires"])
    extras = {"runtime": [], "development": ["dev"], "pdf": ["pdf"],
              "combined": ["dev", "pdf"]}[scope]
    pending.append("vulnscribe" + (f"[{','.join(extras)}]" if extras else ""))
    if "dev" in extras:
        pending.append("build")
    seen = set()
    while pending:
        requirement = Requirement(pending.pop())
        if requirement.url:
            raise ValueError("Direct URL dependencies are outside reviewed lock policy")
        name, _ = package_pair(requirement.name, "0")
        dist = packages.get(name)
        if dist is None or not requirement.specifier.contains(dist.version, prereleases=True):
            raise ValueError(f"Unsatisfied locked dependency: {name}")
        key = (name, frozenset(requirement.extras))
        if key in seen:
            continue
        seen.add(key)
        if not set(requirement.extras) <= set(dist.metadata.get_all("Provides-Extra", [])):
            raise ValueError(f"Unknown extra for locked distribution: {name}")
        for item in dist.requires or []:
            child = Requirement(item)
            if child.marker is None or any(
                child.marker.evaluate({"extra": extra}) for extra in ["", *requirement.extras]
            ):
                pending.append(item)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["validate", "verify", "verify-app"])
    parser.add_argument("locks", nargs="+", type=Path)
    parser.add_argument("--scope", choices=["runtime", "development", "pdf", "combined"])
    parser.add_argument("--project", type=Path, default=Path("pyproject.toml"))
    args = parser.parse_args()
    entries = combine(args.locks)
    if args.mode != "validate":
        require_inventory(entries, installed_packages(), app=args.mode == "verify-app")
    if args.mode == "verify-app":
        if args.scope is None:
            parser.error("verify-app requires --scope")
        verify_declared_dependencies(args.scope, args.project)
    print(f"Reviewed lock {args.mode}: {len(entries)} third-party distributions")


if __name__ == "__main__":
    main()
