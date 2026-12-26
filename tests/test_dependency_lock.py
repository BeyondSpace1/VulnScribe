import hashlib
from zipfile import ZipFile

import pytest

from scripts import dependency_lock
from scripts.dependency_lock import candidate_lock, parse_pairs, verify_replay


def synthetic_wheel(directory, name="Example", version="1.0", metadata=None):
    path = directory / f"{name}-{version}-py3-none-any.whl"
    with ZipFile(path, "w") as wheel:
        wheel.writestr(
            f"{name}-{version}.dist-info/METADATA",
            metadata or f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        )
    return path


def test_candidate_hashes_exact_wheel_bytes(tmp_path):
    wheel = synthetic_wheel(tmp_path)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    assert candidate_lock(parse_pairs(["example==1.0"]), tmp_path) == [
        f"example==1.0 --hash=sha256:{digest}",
    ]


@pytest.mark.parametrize("lines", [
    [],
    ["example==1.0", "Example==1.0"],
    ["vulnscribe==0.2.0a2"],
    ["example>=1.0"],
    ["example==1.0 --index-url https://example.invalid"],
])
def test_reject_invalid_or_duplicate_inventory(lines):
    with pytest.raises((ValueError, TypeError)):
        parse_pairs(lines)


def test_reject_incomplete_or_wrong_wheelhouse(tmp_path):
    expected = parse_pairs(["example==1.0"])
    with pytest.raises(ValueError):
        candidate_lock(expected, tmp_path)
    synthetic_wheel(tmp_path, version="2.0")
    with pytest.raises(ValueError):
        candidate_lock(expected, tmp_path)


def test_reject_unexpected_wheel_and_nonwheel(tmp_path):
    synthetic_wheel(tmp_path)
    extra = synthetic_wheel(tmp_path, name="Extra")
    with pytest.raises(ValueError):
        candidate_lock({"example": "1.0"}, tmp_path)
    extra.unlink()
    (tmp_path / "other.txt").write_text("not a wheel")
    with pytest.raises(ValueError):
        candidate_lock({"example": "1.0"}, tmp_path)


def test_reject_duplicate_wheel_identity(tmp_path):
    wheel = synthetic_wheel(tmp_path)
    (tmp_path / "Example-1.0-1-py3-none-any.whl").write_bytes(wheel.read_bytes())
    with pytest.raises(ValueError):
        candidate_lock({"example": "1.0"}, tmp_path)


def test_reject_ambiguous_metadata(tmp_path):
    synthetic_wheel(tmp_path, metadata="Name: Example\nName: Extra\nVersion: 1.0\n")
    with pytest.raises(ValueError):
        candidate_lock({"example": "1.0"}, tmp_path)


def test_replay_requires_exact_inventory():
    expected = {"example": "1.0"}
    verify_replay(expected, [("Example", "1.0")])
    for actual in ([], [("example", "2.0")], [("example", "1.0"), ("extra", "1.0")],
                   [("example", "1.0"), ("Example", "1.0")]):
        with pytest.raises(ValueError):
            verify_replay(expected, actual)

def test_replay_metadata_excludes_source_checkout(tmp_path, monkeypatch):
    purelib = tmp_path / "site-packages"
    metadata = purelib / "Example-1.0.dist-info"
    metadata.mkdir(parents=True)
    (metadata / "METADATA").write_text("Name: Example\nVersion: 1.0\n")
    ambient = tmp_path / "VulnScribe.egg-info"
    ambient.mkdir()
    (ambient / "PKG-INFO").write_text("Name: VulnScribe\nVersion: 0.2.0a2\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(dependency_lock.sysconfig, "get_paths", lambda: {
        "purelib": str(purelib), "platlib": str(purelib),
    })
    verify_replay({"example": "1.0"}, dependency_lock.installed_packages())
