# Contributing to VulnScribe

Thank you for helping build an evidence-first, privacy-first security framework.

## Before submitting

Read [project context](docs/PROJECT_CONTEXT.md), [decision log](docs/DECISIONS.md), [work queue](docs/WORK_QUEUE.md), [security model](docs/SECURITY.md), and [development workflow](AGENTS.md). Discuss material scope changes before implementing them.

- Work only on authorized artifacts; use small, synthetic fixtures.
- Never post credentials, private findings, private source, unredacted logs or security reproduction details publicly. Follow [SECURITY.md](SECURITY.md) for vulnerability disclosure.
- Prefer small, focused changes. Preserve candidate finding semantics, authorization boundaries, existing tests, dependency locks and security gates.
- Document behavior, evidence, limitations and exact revision-tested results.
- Do not bypass the native release blocker ([PR #17](https://github.com/BeyondSpace1/VulnScribe/pull/17), [Issue #19](https://github.com/BeyondSpace1/VulnScribe/issues/19)).
- Disclose AI assistance and third-party material where relevant; verify all proposed code and avoid submitting content without the necessary rights.

## Review and verification

Use existing [verification instructions](AGENTS.md#verification) and approved CI. Add focused regression tests for runtime changes. No merge, release, security-setting change or deployment is implied by a passing check. Keep the PR scope clear and use the pull request checklist.

## Contribution rights

Licensing and contributor-rights review is pending. This guide is not a contributor license agreement, copyright assignment, code license, or grant of commercialization rights. Discuss contribution terms with the maintainer before submitting substantive third-party code. Do not assume a public repository is open source. See [licensing review](docs/LICENSING_REVIEW.md).

Follow the [code of conduct](CODE_OF_CONDUCT.md).
