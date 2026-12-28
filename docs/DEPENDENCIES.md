# Dependency inventory

Declared direct dependencies from pyproject.toml:

| Scope | Component | Declared constraint |
|---|---|---|
| Runtime | FastAPI | >=0.115,<1.0 |
| Runtime | Uvicorn (standard extras) | >=0.30,<1.0 |
| Runtime | Pydantic | >=2.8,<3.0 |
| Runtime | Typer | >=0.12,<1.0 |
| Runtime | Rich | >=13.7,<15.0 |
| Runtime | Jinja2 | >=3.1,<4.0 |
| Optional PDF | pydyf | >=0.13.0,<0.14 |
| Development | pytest | >=9.0.3,<10 |
| Development | httpx2 | >=2.18.1,<3 |
| Development | Starlette (TestClient compatibility) | >=1.11.2,<2 |
| Development | Ruff | >=0.6 |
| Development | mypy | >=1.11 |
| Build | setuptools | >=69 |
| Build | wheel | unconstrained |

CI additionally installs build. This is a declaration inventory, not a resolved
SBOM or vulnerability audit. Transitive versions vary with platform and resolution.
Next steps: reviewed lock/constraints per supported environment, resolved CycloneDX
or SPDX SBOM, advisory review, license review and build provenance. Do not claim
reproducible builds or absence of vulnerable dependencies until verified.


## Phase 1.1 dependency security

The dependency-security workflow resolves separate runtime, development and
PDF environments on Linux for five reviewed Python versions. It checks known advisory
data without re-resolving exact installed versions, then validates and retains
a CycloneDX inventory for successful jobs. This is not a lockfile, a license
audit or a comprehensive supply-chain security assessment. See
SECURE_DEVELOPMENT.md for scope, evidence and remaining gaps.

The development constraints were updated after advisory and TestClient review.
The PDF stack is replaced with pydyf, a text-only generation path with no mandatory
third-party dependencies; Pillow and WeasyPrint must be absent in the isolated PDF
scope. Poppler's pdftotext is used only on synthetic CI fixtures for independent
readability validation; its native/OS dependency chain is outside pip-audit scope.
Re-audit all scopes; constraint changes alone do not establish remediation.

## Reviewed Linux CI wheel locks

See `locks/` and SUPPLY_CHAIN.md for the fifteen version- and SHA-256-pinned
scope files. CI enforcement is under verification; other platforms and
user installation remain unlocked. Package version ranges in pyproject.toml
continue to describe compatibility, not an enforced install lock.

Phase 1.3A adds reviewed Linux x86-64 wheel locks for standard CPython 3.13–3.15 using the same existing exact package versions. The CPython and native library security baseline is documented in [RUNTIME_SECURITY.md](RUNTIME_SECURITY.md). The native release gate is currently blocked; dependency audits alone do not clear that blocker.
