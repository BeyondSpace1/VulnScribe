# Cryptographic agility

Secure Preview establishes policy, not a new cryptographic subsystem. Use maintained
libraries and standardized algorithms; never implement custom primitives.
Inventory cryptographic dependencies and uses before introducing signing, encryption
or key management. Record algorithm, purpose, provider, version, key lifecycle,
data lifetime and migration constraints. Keep keys separate from reports and artifacts.

Future report signatures require canonical serialization, trusted key distribution,
algorithm identifiers, verification policy and negative tests. A digest alone is
not authenticity. Current origin labels are not signatures.

Evaluate NIST FIPS 203 (ML-KEM), 204 (ML-DSA) and 205 (SLH-DSA) when relevant to
actual use cases and supported implementations. Assess long-lived confidentiality
and interoperability before migration. Do not claim quantum resistance or label
all conventional public-key usage as an immediately exploitable vulnerability.
No PQC provider or signing capability is implemented by this document.

## Phase 1.4 first inventory increment

[CRYPTO_INVENTORY.json](CRYPTO_INVENTORY.json) records a scoped, machine-readable
set of reviewed crypto uses and planned capabilities, with purpose, provider,
evidence, key lifecycle, data lifetime and migration constraints. It is not
a complete CBOM, a standardized CycloneDX CBOM export or a vulnerability audit.
Do not record secret keys, private artifacts or operator identities.

Run `python -m scripts.crypto_inventory` in an authorized checkout/runtime
to observe the Python and OpenSSL display/numerical versions and selected
distribution metadata. The command performs no networking, installation,
signing, encryption, approval or system modification. Its output is not
a verified native linkage or publisher identity and must not override the
native gate. Report versions only for the observed environment.

PR #17 remains blocked and is tracked in
[issue #19](https://github.com/BeyondSpace1/VulnScribe/issues/19).
The inventory distinguishes the unmerged attestation capability from the
current baseline and explicitly marks planned PQC and missing key management.
Expand and review the inventory for native/OS, build, browser, transitive and
platform-specific crypto before claiming coverage or enforcing new policy.
