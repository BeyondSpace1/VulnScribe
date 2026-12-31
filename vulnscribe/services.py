"""Shared analysis use case for local API and CLI."""

from collections import Counter
from threading import BoundedSemaphore

from vulnscribe.core import ScannerRegistry, code_target, http_target
from vulnscribe.models import CodeScanRequest, HttpScanRequest, ScanResult, Severity
from vulnscribe.security.redaction import redact_evidence


class ScanCapacityError(RuntimeError):
    """All analysis slots are occupied."""


class IsolationUnavailable(RuntimeError):
    """No approved isolated scanner is available."""


class ScanService:
    def __init__(self, registry=None, max_concurrent: int = 2, *, require_isolation=False):
        if type(require_isolation) is not bool:
            raise ValueError("require_isolation must be boolean")
        self._require_isolation = require_isolation
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be positive")
        self.registry = registry if registry is not None else ScannerRegistry()
        self._slots = BoundedSemaphore(max_concurrent)

    def scan_code(self, request: CodeScanRequest):
        return self._run(code_target(request.filename, request.source, request.language))

    def scan_http(self, request: HttpScanRequest):
        return self._run(
            http_target(request.target_label, request.raw_response, request.transport_scheme)
        )

    def _run(self, target):
        if not self._slots.acquire(blocking=False):
            raise ScanCapacityError("Analysis capacity unavailable")
        try:
            if self._require_isolation:
                # A successful synthetic pilot never grants access to the registry.
                raise IsolationUnavailable("Isolated scanning unavailable")
            result = self.registry.run(target)
            return protect_result(result, origin="engine_generated")
        finally:
            self._slots.release()


def protect_result(result: ScanResult, *, origin):
    findings = []
    for finding in result.findings:
        evidence = redact_evidence(finding.evidence)
        if finding.rule_id == "VS-PY-004":
            evidence = "Credential-like assignment detected; value withheld."
        updates = {"evidence": evidence}
        if origin == "client_supplied":
            updates.update(
                validation_status="needs_review",
                cvss_version=None,
                cvss_score=None,
                cvss_vector=None,
            )
        findings.append(finding.model_copy(update=updates))
    counts = Counter(finding.severity.value for finding in findings)
    return result.model_copy(update={
        "origin": origin,
        "findings": findings,
        "summary": {severity.value: counts[severity.value] for severity in Severity},
    })
