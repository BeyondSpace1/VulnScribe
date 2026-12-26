"""Enforce the reviewed CI interpreter baseline and record public runtime metadata."""

import argparse
import json
import platform
import re
import sqlite3
import ssl
import sys
import sysconfig
from pathlib import Path
from xml.parsers import expat

# Reviewed upstream releases, 2026-12-26. Changes require a reviewed PR.
BASELINES = {
    "3.11": "3.11.18",
    "3.12": "3.12.16",
    "3.13": "3.13.18",
    "3.14": "3.14.11",
    "3.15": "3.15.3",
}


def validate(branch: str, version: str, implementation: str, release: str,
             system: str, machine: str, free_threaded: bool) -> None:
    if BASELINES.get(branch) != version:
        raise ValueError("Interpreter does not match the reviewed patch baseline")
    if implementation != "CPython" or release != "final" or free_threaded:
        raise ValueError("Expected standard, final CPython (not free-threaded)")
    if system != "Linux" or machine != "x86_64":
        raise ValueError("Runtime lock scope is Linux x86-64")


def validate_native(openssl: str, expat_version: str) -> None:
    """Conservative upstream floors for the release candidate; no implicit backports."""
    tls = re.fullmatch(r"OpenSSL 3\.5\.(\d+)(?: [^\n]+)?", openssl)
    xml = re.fullmatch(r"expat_(\d+)\.(\d+)\.(\d+)", expat_version)
    problems = []
    if not tls or int(tls.group(1)) < 11:
        problems.append("OpenSSL requires reviewed 3.5.11+ or separately proven backports")
    if not xml or tuple(map(int, xml.groups())) < (2, 11, 0):
        problems.append("Expat requires 2.11.0+ or separately proven backports")
    if problems:
        raise ValueError("; ".join(problems))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("branch", choices=sorted(BASELINES))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--release-ready", action="store_true")
    args = parser.parse_args()
    data = {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "release": sys.version_info.releaselevel,
        "system": platform.system(),
        "machine": platform.machine(),
        "free_threaded": bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
        "openssl": ssl.OPENSSL_VERSION,
        "sqlite": sqlite3.sqlite_version,
        "expat": expat.EXPAT_VERSION,
    }
    if args.record:
        if args.record.stat().st_size > 4096:
            parser.error("Runtime record is too large")
        data = json.loads(args.record.read_text(encoding="utf-8"))
    validate(args.branch, data["python"], data["implementation"], data["release"],
             data["system"], data["machine"], data["free_threaded"])
    encoded = json.dumps(data, sort_keys=True)
    if args.output:
        args.output.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    if args.release_ready:
        validate_native(data["openssl"], data["expat"])
        print("Primary native version floor satisfied; separate provenance review still required")


if __name__ == "__main__":
    main()
