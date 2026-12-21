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
