# Preliminary licensing and dependency-rights review

**Date:** 2026-12-28. **Status:** review only; owner directs retention of the existing licensing state. No new first-party licensing, assignment, subscription, trademark or redistribution terms are adopted. This is an engineering inventory, not legal advice or clearance for commercial distribution.

## First-party rights

Reviewed Git trees for main `f0b7d78e0456afc5aebb2ec9b4ce1cf949b20fe3`, Phase 1.4 `d9b053731376f438e213b6320bea302d878caf25` and published tag `v0.2.0-alpha.1` (`20665687971783ecab45432a61aff953a36e62fe`). No explicit LICENSE/COPYING/NOTICE/COPYRIGHT-named files were found in those trees. GitHub's repository license metadata was null; the reviewed pyproject.toml declares no first-party license field. A main-history query for the exact path LICENSE returned no entries. This does not rule out historic grants, file-level notices, external agreements or other branches.

The repository is public; view/fork rights under GitHub's terms are not equivalent to a general open-source or commercial code license. Refer to [GitHub licensing guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository) and [Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service). Do not add unsupported copyright claims or revoke prior grants by implication. Contributor ownership, third-party or AI-assisted provenance, external grants and all historical rights require further review. ChatGPT acknowledgement is not a copyright assignment.

## Dependency metadata inventory

The six [Linux wheel locks](../locks/) at the reviewed Phase 1.4 head identify 32 runtime, 33 PDF and 46 development distributions on each of Python 3.11 and 3.12; 47 distinct versioned distributions in the union. R = runtime lock, D = development lock, P = PDF lock (not a determination of what is distributed). Build/bootstrap tools may appear in these scopes. Exact release metadata reported by each linked PyPI page was checked on the review date (librt latest page explicitly identified 0.17.0). Legacy classifiers/free text are identified as such. This is a license-metadata review only, not a verification of license files inside hash-pinned wheels, native assets or vendored code.

| Package/version (source) | Lock scope | Declared license / metadata finding |
| --- | --- | --- |
| [annotated-doc 0.0.7](https://pypi.org/project/annotated-doc/0.0.7/) | R, D, P | MIT |
| [annotated-types 0.8.0](https://pypi.org/project/annotated-types/0.8.0/) | R, D, P | MIT |
| [anyio 4.16.0](https://pypi.org/project/anyio/4.16.0/) | R, D, P | MIT |
| [ast-serialize 0.13.1](https://pypi.org/project/ast-serialize/0.13.1/) | D | MIT |
| [build 1.6.1](https://pypi.org/project/build/1.6.1/) | D | MIT |
| [click 8.5.1](https://pypi.org/project/click/8.5.1/) | R, D, P | BSD-3-Clause |
| [fastapi 0.168.5](https://pypi.org/project/fastapi/0.168.5/) | R, D, P | MIT |
| [h11 0.16.0](https://pypi.org/project/h11/0.16.0/) | R, D, P | MIT (legacy) |
| [httpcore2 2.18.2](https://pypi.org/project/httpcore2/2.18.2/) | D | BSD-3-Clause |
| [httptools 0.9.0](https://pypi.org/project/httptools/0.9.0/) | R, D, P | MIT |
| [httpx2 2.18.2](https://pypi.org/project/httpx2/2.18.2/) | D | BSD-3-Clause |
| [idna 3.22](https://pypi.org/project/idna/3.22/) | R, D, P | BSD-3-Clause |
| [iniconfig 2.3.1](https://pypi.org/project/iniconfig/2.3.1/) | D | MIT |
| [jinja2 3.1.6](https://pypi.org/project/jinja2/3.1.6/) | R, D, P | BSD (legacy; clause count not established) |
| [librt 0.17.0](https://pypi.org/project/librt/) | D | MIT |
| [markdown-it-py 4.4.0](https://pypi.org/project/markdown-it-py/4.4.0/) | R, D, P | MIT (legacy) |
| [markupsafe 3.0.4](https://pypi.org/project/markupsafe/3.0.4/) | R, D, P | BSD-3-Clause |
| [mdurl 0.1.2](https://pypi.org/project/mdurl/0.1.2/) | R, D, P | MIT (legacy) |
| [mypy 2.5.0](https://pypi.org/project/mypy/2.5.0/) | D | MIT |
| [mypy-extensions 1.2.0](https://pypi.org/project/mypy-extensions/1.2.0/) | D | MIT |
| [opentelemetry-api 1.46.2](https://pypi.org/project/opentelemetry-api/1.46.2/) | R, D, P | Apache-2.0 |
| [packaging 26.4](https://pypi.org/project/packaging/26.4/) | R, D, P | Apache-2.0 OR BSD-2-Clause |
| [pathspec 1.1.1](https://pypi.org/project/pathspec/1.1.1/) | D | MPL-2.0 |
| [pip 26.3.1](https://pypi.org/project/pip/26.3.1/) | R, D, P | MIT |
| [pluggy 1.7.0](https://pypi.org/project/pluggy/1.7.0/) | D | MIT (legacy) |
| [pydantic 2.14.4](https://pypi.org/project/pydantic/2.14.4/) | R, D, P | MIT |
| [pydantic-core 2.50.5](https://pypi.org/project/pydantic-core/2.50.5/) | R, D, P | MIT |
| [pydyf 0.13.0](https://pypi.org/project/pydyf/0.13.0/) | P | BSD (legacy) |
| [pygments 2.21.1](https://pypi.org/project/pygments/2.21.1/) | R, D, P | BSD-2-Clause |
| [pyproject-hooks 1.3.3](https://pypi.org/project/pyproject-hooks/1.3.3/) | D | MIT |
| [pytest 9.2.0](https://pypi.org/project/pytest/9.2.0/) | D | MIT |
| [python-dotenv 1.2.5](https://pypi.org/project/python-dotenv/1.2.5/) | R, D, P | BSD-3-Clause |
| [pyyaml 6.0.5](https://pypi.org/project/pyyaml/6.0.5/) | R, D, P | MIT (legacy) |
| [rich 14.3.4](https://pypi.org/project/rich/14.3.4/) | R, D, P | MIT (legacy) |
| [ruff 0.17.8](https://pypi.org/project/ruff/0.17.8/) | D | MIT |
| [setuptools 84.2.1](https://pypi.org/project/setuptools/84.2.1/) | R, D, P | MIT |
| [shellingham 1.5.4](https://pypi.org/project/shellingham/1.5.4/) | R, D, P | ISC (legacy) |
| [starlette 1.11.2](https://pypi.org/project/starlette/1.11.2/) | R, D, P | BSD-3-Clause |
| [truststore 0.10.5](https://pypi.org/project/truststore/0.10.5/) | D | MIT |
| [typer 0.29.5](https://pypi.org/project/typer/0.29.5/) | R, D, P | MIT |
| [typing-extensions 4.16.0](https://pypi.org/project/typing-extensions/4.16.0/) | R, D, P | PSF-2.0 |
| [typing-inspection 0.4.5](https://pypi.org/project/typing-inspection/0.4.5/) | R, D, P | MIT |
| [uvicorn 0.58.0](https://pypi.org/project/uvicorn/0.58.0/) | R, D, P | BSD-3-Clause |
| [uvloop 0.24.0](https://pypi.org/project/uvloop/0.24.0/) | R, D, P | Apache and MIT classifiers / legacy MIT text; reconcile actual files |
| [watchfiles 1.3.0](https://pypi.org/project/watchfiles/1.3.0/) | R, D, P | MIT (legacy) |
| [websockets 17.4](https://pypi.org/project/websockets/17.4/) | R, D, P | BSD-3-Clause |
| [wheel 0.48.0](https://pypi.org/project/wheel/0.48.0/) | R, D, P | MIT |

## Follow-up before selecting commercial terms or distributing a new edition

- Verify each exact wheel's license expression, license files, copyright notices and bundled components against the approved hashes. Retain applicable notices and assess source-distribution obligations. Reconcile ambiguities in BSD legacy metadata and uvloop; review the OR expression for packaging without assuming both alternatives apply.
- Review MPL-2.0 pathspec (development scope): review file-level obligations, any modifications and whether it appears in a distributed artifact. [MPL 2.0 text](https://www.mozilla.org/en-US/MPL/2.0/). A development lock alone does not establish redistribution.
- Review compiled wheels, Rust/C vendoring, interpreter and OpenSSL/native dependencies, OS/container packages, build/audit tooling, GitHub Actions and the synthetic CI PDF reader. Inspect actual Windows/macOS packages if introduced. Current advisory/SBOM CI verifies inventory and known advisory checks, not license compliance.
- Review earlier releases, file-level headers, upstream assets, branding provenance, contributor rights and any external permissions or obligations; review actual proposed distribution inventory and notices with qualified legal counsel. Do not represent a dependency license as the first-party project license.
- Only after owner and legal review, decide whether free core, paid extensions, hosted services or separate commercial terms suit the product. No entitlement enforcement or paid offering is authorized at this stage. Preserve D-015 and all security/release gates.

## Evidence and scope

See [dependency inventory](DEPENDENCIES.md), [supply chain](SUPPLY_CHAIN.md) and [release records](RELEASES.md). The audited baseline's [dependency-security run](https://github.com/BeyondSpace1/VulnScribe/actions/runs/52223450440) and [verification run](https://github.com/BeyondSpace1/VulnScribe/actions/runs/52223450457) completed successfully; neither is legal clearance. No dependency, package metadata or license file is modified in this redesign.
