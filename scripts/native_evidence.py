"""Bind primary build runtime fingerprints to the candidate and trusted CI context."""

import _hashlib
import _sqlite3
import _ssl
import argparse
import hashlib
import json
import os
import platform
import pyexpat
import re
import sqlite3
import ssl
import stat
import sys
import sysconfig
from pathlib import Path
from xml.parsers import expat

from scripts.runtime_baseline import validate, validate_native

LIBRARIES = ("ssl", "crypto", "sqlite3", "expat", "python")
MODULES = ("interpreter", "_ssl", "_hashlib", "_sqlite3", "pyexpat")
DIGEST = re.compile(r"[0-9a-f]{64}")
CONTEXT = {
    "revision": "GITHUB_SHA",
    "run": "GITHUB_RUN_ID",
    "attempt": "GITHUB_RUN_ATTEMPT",
}


def digest_file(path: Path, mapped_identity: tuple[int, int, int] | None = None) -> str:
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Native evidence must reference regular files")
        identity = (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
        if mapped_identity is not None and identity != mapped_identity:
            raise ValueError("Mapped native library no longer matches its backing file")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def library_family(name: str) -> str | None:
    for library in LIBRARIES:
        if re.fullmatch(rf"lib{library}(?:[0-9.]*[a-z]?)?\.so(?:\.[0-9]+)*", name):
            return library
    return None


def mapped_libraries() -> dict[str, list[str]]:
    """Fingerprint mapped shared libraries, not the system openssl executable."""
    paths: dict[str, dict[tuple[int, int, int], Path]] = {key: {} for key in LIBRARIES}
    for line in Path("/proc/self/maps").read_text(encoding="utf-8").splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) != 6:
            continue
        _, _, _, device, inode, filename = parts
        deleted = filename.endswith(" (deleted)")
        path = Path(filename.removesuffix(" (deleted)"))
        family = library_family(path.name)
        if family is None:
            continue
        if deleted or not path.is_absolute() or not int(inode):
            raise ValueError("Unverifiable mapped native library")
        major, minor = (int(value, 16) for value in device.split(":"))
        paths[family][(major, minor, int(inode))] = path
    if any(len(items) > 1 for items in paths.values()):
        raise ValueError("Multiple mapped copies of a native library")
    return {
        family: [digest_file(path, identity) for identity, path in items.items()]
        for family, items in paths.items()
    }


def ci_context() -> dict[str, str]:
    result = {key: os.environ[env] for key, env in CONTEXT.items()}
    if not re.fullmatch(r"[0-9a-f]{40}", result["revision"]):
        raise ValueError("Invalid source revision")
    if any(not re.fullmatch(r"[1-9][0-9]*", result[key]) for key in ("run", "attempt")):
        raise ValueError("Invalid workflow identity")
    return result


def collect(wheel: Path) -> dict:
    validate(
        "3.14", platform.python_version(), platform.python_implementation(),
        sys.version_info.releaselevel, platform.system(), platform.machine(),
        bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
    )
    # Exercise SQLite before looking at the loaded library mappings.
    with sqlite3.connect(":memory:") as connection:
        (source_id,) = connection.execute("SELECT sqlite_source_id()").fetchone()
    modules = {
        "interpreter": sys.executable,
        "_ssl": _ssl.__file__,
        "_hashlib": _hashlib.__file__,
        "_sqlite3": _sqlite3.__file__,
        "pyexpat": pyexpat.__file__,
    }
    identity = {
        "python": platform.python_version(),
        "openssl": ssl.OPENSSL_VERSION,
        "sqlite": sqlite3.sqlite_version,
        "sqlite_source_id": source_id,
        "expat": expat.EXPAT_VERSION,
        "modules": {key: digest_file(Path(path)) for key, path in modules.items()},
        "mapped": mapped_libraries(),
    }
    return {
        "schema": 1,
        "context": ci_context(),
        "wheel_sha256": digest_file(wheel),
        "identity": identity,
    }


def fingerprint(identity: dict) -> str:
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def verify_record(record: dict, context: dict, wheel_sha256: str, approved: list[str]) -> str:
    if (
        set(record) != {"schema", "context", "wheel_sha256", "identity"}
        or type(record["schema"]) is not int
        or record["schema"] != 1
        or record["context"] != context
        or not DIGEST.fullmatch(wheel_sha256)
        or record["wheel_sha256"] != wheel_sha256
    ):
        raise ValueError("Native evidence schema, workflow identity or wheel digest mismatch")
    identity = record["identity"]
    if set(identity) != {
        "python", "openssl", "sqlite", "sqlite_source_id", "expat", "modules", "mapped",
    }:
        raise ValueError("Invalid native identity fields")
    if identity["python"] != "3.14.11":
        raise ValueError("Native evidence must identify the reviewed primary interpreter")
    if not re.fullmatch(r"\d+\.\d+\.\d+", identity["sqlite"]):
        raise ValueError("Invalid SQLite version")
    if not re.fullmatch(r"[\w :.+-]{1,160}", identity["sqlite_source_id"], re.ASCII):
        raise ValueError("Invalid SQLite source identity")
    modules, mapped = identity["modules"], identity["mapped"]
    if set(modules) != set(MODULES) or set(mapped) != set(LIBRARIES):
        raise ValueError("Incomplete native module or library inventory")
    if any(not isinstance(value, str) or not DIGEST.fullmatch(value) for value in modules.values()):
        raise ValueError("Invalid native module digest")
    for values in mapped.values():
        if not isinstance(values, list) or len(values) > 1 or any(
            not isinstance(value, str) or not DIGEST.fullmatch(value) for value in values
        ):
            raise ValueError("Ambiguous or invalid native library inventory")
    if not isinstance(approved, list) or any(
        not isinstance(value, str) or not DIGEST.fullmatch(value) for value in approved
    ):
        raise ValueError("Invalid reviewed native fingerprint policy")
    result = fingerprint(identity)
    problems = []
    try:
        validate_native(identity["openssl"], identity["expat"])
    except ValueError as error:
        problems.append(str(error))
    if result not in approved:
        problems.append("Native runtime fingerprint has no reviewed source and advisory approval")
    if problems:
        raise ValueError("; ".join(problems))
    return result


def read_json(path: Path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 16384:
        raise ValueError("Invalid native evidence or policy file")
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("capture")
    capture.add_argument("--wheel", type=Path, required=True)
    capture.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--record", type=Path, required=True)
    verify.add_argument("--wheel-sha256", required=True)
    verify.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "capture":
            record = collect(args.wheel)
            args.output.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
            print("Observed native runtime fingerprint:", fingerprint(record["identity"]))
        else:
            record = read_json(args.record)
            result = verify_record(
                record, ci_context(), args.wheel_sha256, read_json(args.policy),
            )
            print("Reviewed native runtime fingerprint:", result)
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Native evidence rejected: {error}\n")


if __name__ == "__main__":
    main()
