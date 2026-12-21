"""Shared analysis use case for local API and CLI."""

from threading import BoundedSemaphore

from vulnscribe.core import ScannerRegistry, code_target, http_target
from vulnscribe.models import CodeScanRequest, HttpScanRequest, ScanResult
from vulnscribe.security.redaction import redact_evidence


class ScanCapacityError(RuntimeError):
    """All analysis slots are occupied."""


class ScanService:
    def __init__(self, registry=None, max_concurrent: int = 2):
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
            result = self.registry.run(target)
            return protect_result(result, origin="engine_generated")
        finally:
            self._slots.release()


def protect_result(result: ScanResult, *, origin):
    findings = [
        finding.model_copy(update={"evidence": redact_evidence(finding.evidence)})
        for finding in result.findings
    ]
    return result.model_copy(update={"origin": origin, "findings": findings})
