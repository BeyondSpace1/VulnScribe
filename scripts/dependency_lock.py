"""Generate and verify a platform-specific candidate lock from an audited inventory."""

import argparse
import hashlib
import sysconfig
from email.parser import BytesParser
from importlib.metadata import distributions
from pathlib import Path
from zipfile import ZipFile

from scripts.security_inventory import package_pair


def parse_pairs(lines: list[str]) -> dict[str, str]:
    expected = {}
    for line in lines:
        name, version = package_pair(*line.split("==", 1))
        if name in expected or name == "vulnscribe":
            raise ValueError("Duplicate or first-party distribution in dependency inventory")
        expected[name] = version
    if not expected:
        raise ValueError("Empty dependency inventory")
    return expected


def wheel_pair(path: Path) -> tuple[str, str]:
    with ZipFile(path) as wheel:
        metadata = [
            entry for entry in wheel.infolist()
            if entry.filename.endswith(".dist-info/METADATA") and entry.filename.count("/") == 1
        ]
        if len(metadata) != 1 or metadata[0].file_size > 2_000_000:
            raise ValueError("Invalid wheel metadata")
        message = BytesParser().parsebytes(wheel.read(metadata[0]))
        if len(message.get_all("Name", [])) != 1 or len(message.get_all("Version", [])) != 1:
            raise ValueError("Invalid wheel package identity")
        return package_pair(message["Name"], message["Version"])


def candidate_lock(expected: dict[str, str], wheelhouse: Path) -> list[str]:
    found = {}
    for path in sorted(wheelhouse.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
            raise ValueError("Wheelhouse must contain only regular wheel files")
        name, version = wheel_pair(path)
        if name in found or expected.get(name) != version:
            raise ValueError("Wheelhouse does not match audited inventory")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        found[name] = f"{name}=={version} --hash=sha256:{digest}"
    if not found or found.keys() != expected.keys():
        raise ValueError("Incomplete wheelhouse")
    return [found[name] for name in sorted(found)]


def verify_replay(expected: dict[str, str], packages) -> None:
    actual = {}
    for name, version in packages:
        name, version = package_pair(name, version)
        if name in actual:
            raise ValueError("Duplicate replay distribution")
        actual[name] = version
    if not expected or actual != expected:
        missing = sorted(f"{name}=={version}" for name, version in expected.items()
                         if actual.get(name) != version)
        unexpected = sorted(f"{name}=={version}" for name, version in actual.items()
                            if expected.get(name) != version)
        raise ValueError(f"Replay inventory mismatch: missing={missing}; unexpected={unexpected}")


def installed_packages():
    # Inspect only the replay interpreter's actual install directories. Running
    # a module from a checkout can expose source-tree egg-info via sys.path.
    paths = sysconfig.get_paths()
    locations = sorted({paths["purelib"], paths["platlib"]})
    return ((item.metadata["Name"], item.version) for item in distributions(path=locations))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    generate = sub.add_parser("generate")
    generate.add_argument("wheelhouse", type=Path)
    generate.add_argument("output", type=Path)
    sub.add_parser("verify-replay")
    args = parser.parse_args()
    expected = parse_pairs(args.inventory.read_text(encoding="utf-8").splitlines())
    if args.command == "generate":
        lock = candidate_lock(expected, args.wheelhouse)
        args.output.write_text("\n".join(lock) + "\n", encoding="utf-8")
        print(f"Candidate SHA-256 wheel lock generated for {len(lock)} dependencies")
    else:
        verify_replay(expected, installed_packages())
        print("Offline hash-checked replay inventory verified")


if __name__ == "__main__":
    main()
