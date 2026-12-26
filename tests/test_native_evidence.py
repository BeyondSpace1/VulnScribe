"""Native evidence policy tests use synthetic identities, never a real approval."""

import copy

import pytest

from scripts.native_evidence import fingerprint, library_family, verify_record

CONTEXT = {"revision": "a" * 40, "run": "123", "attempt": "1"}
WHEEL = "b" * 64


def record():
    return {
        "schema": 1,
        "context": CONTEXT.copy(),
        "wheel_sha256": WHEEL,
        "identity": {
            "python": "3.14.11",
            "openssl": "OpenSSL 3.5.11",
            "sqlite": "3.55.0",
            "sqlite_source_id": "2026-12-05 19:17:24 " + "c" * 64,
            "expat": "expat_2.11.0",
            "modules": {
                key: "d" * 64
                for key in ("interpreter", "_ssl", "_hashlib", "_sqlite3", "pyexpat")
            },
            "mapped": {
                "ssl": ["e" * 64], "crypto": ["f" * 64],
                "sqlite3": [], "expat": [], "python": [],
            },
        },
    }


def test_reviewed_native_identity():
    data = record()
    approved = fingerprint(data["identity"])
    assert verify_record(data, CONTEXT, WHEEL, [approved]) == approved


def test_no_approval_is_fail_closed():
    with pytest.raises(ValueError, match="no reviewed source"):
        verify_record(record(), CONTEXT, WHEEL, [])


@pytest.mark.parametrize("key,value", [
    ("revision", "e" * 40),
    ("run", "124"),
    ("attempt", "2"),
])
def test_stale_or_foreign_workflow(key, value):
    data = record()
    data["context"][key] = value
    with pytest.raises(ValueError, match="workflow identity"):
        verify_record(data, CONTEXT, WHEEL, [fingerprint(data["identity"])])


def test_other_wheel_rejected():
    data = record()
    with pytest.raises(ValueError, match="wheel digest mismatch"):
        verify_record(data, CONTEXT, "f" * 64, [fingerprint(data["identity"])])


@pytest.mark.parametrize("key", ["openssl", "expat"])
def test_reviewed_fingerprint_cannot_override_native_floor(key):
    data = record()
    data["identity"][key] = {"openssl": "OpenSSL 3.5.10", "expat": "expat_2.9.0"}[key]
    with pytest.raises(ValueError, match="requires"):
        verify_record(data, CONTEXT, WHEEL, [fingerprint(data["identity"])])


@pytest.mark.parametrize("field,key,value", [
    ("modules", "_ssl", "0" * 64),
    ("mapped", "ssl", ["0" * 64]),
    ("mapped", "sqlite3", ["0" * 64]),
])
def test_changed_native_binary(field, key, value):
    original = record()
    modified = copy.deepcopy(original)
    modified["identity"][field][key] = value
    with pytest.raises(ValueError, match="no reviewed source"):
        verify_record(modified, CONTEXT, WHEEL, [fingerprint(original["identity"])])


def test_missing_module_rejected_even_if_fingerprint_reviewed():
    data = record()
    del data["identity"]["modules"]["_ssl"]
    with pytest.raises(ValueError, match="Incomplete"):
        verify_record(data, CONTEXT, WHEEL, [fingerprint(data["identity"])])


def test_duplicate_library_copies_rejected():
    data = record()
    data["identity"]["mapped"]["ssl"] = ["f" * 64, "f" * 64]
    with pytest.raises(ValueError, match="Ambiguous"):
        verify_record(data, CONTEXT, WHEEL, [fingerprint(data["identity"])])


@pytest.mark.parametrize("name,expected", [
    ("libssl.so.3", "ssl"),
    ("libcrypto.so.3", "crypto"),
    ("libsqlite3.so.0.8.6", "sqlite3"),
    ("libexpat.so.1", "expat"),
    ("libpython3.14.so.1.0", "python"),
    ("libssl-malicious.so", None),
    ("libc.so.6", None),
])
def test_library_family(name, expected):
    assert library_family(name) == expected
