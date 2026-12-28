"""Read-only selected runtime crypto observations; never claim provenance or safety."""

import json
import platform
import ssl
import sys
from importlib.metadata import PackageNotFoundError, version


def package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def collect() -> dict:
    """Return public-version metadata only; no environment, files, keys or network."""
    return {
        "schema": 1,
        "kind": "vulnscribe-runtime-crypto-observation",
        "python": {
            "implementation": sys.implementation.name,
            "version": platform.python_version(),
        },
        "openssl": {
            "display_version": ssl.OPENSSL_VERSION,
            "version_info": list(ssl.OPENSSL_VERSION_INFO),
            "version_number": ssl.OPENSSL_VERSION_NUMBER,
        },
        "packages": {
            "pip": package_version("pip"),
            "uvicorn": package_version("uvicorn"),
            "vulnscribe": package_version("vulnscribe"),
        },
        "assurance": "observation only; not a native security gate, CBOM completeness or approval",
    }


if __name__ == "__main__":
    print(json.dumps(collect(), indent=2, sort_keys=True))
