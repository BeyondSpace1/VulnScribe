"""Runtime policy validation uses synthetic metadata; local host need not match CI."""

import pytest

from scripts.runtime_baseline import BASELINES, validate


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
