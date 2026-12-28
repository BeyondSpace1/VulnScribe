"""Runtime policy validation uses synthetic metadata; local host need not match CI."""

import pytest

from scripts.runtime_baseline import BASELINES, validate, validate_native


@pytest.mark.parametrize("branch,version", BASELINES.items())
def test_reviewed_baselines(branch, version):
    validate(branch, version, "CPython", "final", "Linux", "x86_64", False)


@pytest.mark.parametrize("overrides", [
    {"version": "3.14.10"},
    {"version": "3.14.12"},
    {"branch": "3.10"},
    {"implementation": "PyPy"},
    {"release": "candidate"},
    {"system": "Windows"},
    {"machine": "aarch64"},
    {"free_threaded": True},
])
def test_reject_unreviewed_runtime(overrides):
    metadata = {
        "branch": "3.14", "version": "3.14.11", "implementation": "CPython",
        "release": "final", "system": "Linux", "machine": "x86_64",
        "free_threaded": False,
    }
    with pytest.raises(ValueError):
        validate(**(metadata | overrides))

@pytest.mark.parametrize("openssl,expat_version", [
    ("OpenSSL 3.5.5 27 Jan 2026", "expat_2.11.0"),
    ("OpenSSL 3.5.10", "expat_2.11.0"),
    ("OpenSSL 3.5.11", "expat_2.9.0"),
    ("LibreSSL 3.5.11", "expat_2.11.0"),
    ("OpenSSL 4.0.0", "expat_2.11.0"),
])
def test_reject_unreviewed_native_versions(openssl, expat_version):
    with pytest.raises(ValueError):
        validate_native(openssl, expat_version)


def test_upstream_native_floor():
    # Synthetic policy test, not evidence that these releases are available.
    validate_native("OpenSSL 3.5.11", "expat_2.11.0")
