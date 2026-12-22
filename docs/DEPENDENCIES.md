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
| Optional PDF | WeasyPrint | >=62,<70 |
| Development | pytest | >=8.0,<9.0 |
| Development | httpx | >=0.27,<1.0 |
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
PDF environments on Linux for both Python versions. It checks known advisory
data without re-resolving exact installed versions, then validates and retains
a CycloneDX inventory for successful jobs. This is not a lockfile, a license
audit or a comprehensive supply-chain security assessment. See
SECURE_DEVELOPMENT.md for scope, evidence and remaining gaps.
