from email.message import Message
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import lock_enforcement
from scripts.lock_enforcement import combine, read_lock, require_inventory

HASH = "a" * 64


def lock(tmp_path, name, contents):
    path = tmp_path / name
    path.write_text(contents, encoding="utf-8")
    return path


@pytest.mark.parametrize("contents", [
    "", "demo>=1.0\n", "demo==1.0\n",
    "demo==1.0 --hash=sha256:bad\n",
    f"demo==1.0 --hash=sha256:{HASH} --index-url https://example.invalid\n",
    f"vulnscribe==0.2.0a2 --hash=sha256:{HASH}\n",
    f"demo==1.0 --hash=sha256:{HASH}\ndemo==1.0 --hash=sha256:{HASH}\n",
])
def test_reject_invalid_lock(tmp_path, contents):
    with pytest.raises(ValueError):
        read_lock(lock(tmp_path, "requirements.txt", contents))


def test_combine_checks_hash_and_version_consistency(tmp_path):
    first = lock(tmp_path, "one.txt", f"demo==1.0 --hash=sha256:{HASH}\n")
    second = lock(tmp_path, "two.txt", f"demo==1.0 --hash=sha256:{HASH}\n")
    assert combine([first, second]) == {"demo": ("1.0", HASH)}
    for version, digest in [("2.0", HASH), ("1.0", "b" * 64)]:
        second.write_text(f"demo=={version} --hash=sha256:{digest}\n", encoding="utf-8")
        with pytest.raises(ValueError):
            combine([first, second])


def test_inventory_requires_first_party_and_exact_third_party():
    entries = {"demo": ("1.0", HASH)}
    require_inventory(entries, [("demo", "1.0")])
    require_inventory(entries, [("demo", "1.0"), ("vulnscribe", "0.2.0a2")], app=True)
    for actual in ([], [("demo", "2.0")], [("demo", "1.0"), ("unknown", "1.0")]):
        with pytest.raises(ValueError):
            require_inventory(entries, actual)
    with pytest.raises(ValueError):
        require_inventory(entries, [("demo", "1.0")], app=True)


@pytest.mark.parametrize("python", ["3.11", "3.12"])
def test_committed_lock_scopes_agree(python):
    root = Path(__file__).resolve().parents[1] / "locks"
    runtime, development, pdf = [root / f"linux-py{python}-{scope}.txt"
                                 for scope in ("runtime", "development", "pdf")]
    base = read_lock(runtime)
    assert base.items() <= read_lock(development).items()
    assert base.items() <= read_lock(pdf).items()
    assert read_lock(pdf).keys() - base.keys() == {"pydyf"}
    assert {"pip", "setuptools", "wheel", "packaging"} <= base.keys()
    combine([runtime, development, pdf])


def distribution(name, requirements=(), extras=()):
    metadata = Message()
    metadata["Name"] = name
    for extra in extras:
        metadata["Provides-Extra"] = extra
    return SimpleNamespace(metadata=metadata, version="1.0", requires=list(requirements))


def test_active_extra_closure_requires_transitive_dependency(tmp_path, monkeypatch):
    project = lock(tmp_path, "pyproject.toml", "[build-system]\nrequires = []\n")
    installed = [
        distribution("vulnscribe", ["alpha[feature]"]),
        distribution("alpha", ["child>=1; extra == 'feature'"], ["feature"]),
    ]
    monkeypatch.setattr(lock_enforcement, "distributions", lambda **kwargs: installed)
    with pytest.raises(ValueError, match="child"):
        lock_enforcement.verify_declared_dependencies("runtime", project)
    installed.append(distribution("child"))
    lock_enforcement.verify_declared_dependencies("runtime", project)


def test_direct_url_not_accepted(tmp_path, monkeypatch):
    project = lock(tmp_path, "pyproject.toml", "[build-system]\nrequires = []\n")
    installed = [distribution("vulnscribe", ["demo @ https://example.invalid/demo.whl"])]
    monkeypatch.setattr(lock_enforcement, "distributions", lambda **kwargs: installed)
    with pytest.raises(ValueError, match="Direct URL"):
        lock_enforcement.verify_declared_dependencies("runtime", project)
