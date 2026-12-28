"""Exercise the existing in-process broker baseline with synthetic jobs."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

import pytest

from vulnscribe.models import CodeScanRequest, HttpScanRequest, ScanResult
from vulnscribe.security.limits import AnalysisLimitError
from vulnscribe.services import ScanCapacityError, ScanService

CODE = CodeScanRequest(filename="example.py", source="x = 1")
HTTP = HttpScanRequest(raw_response="HTTP/1.1 200 OK\r\n\r\n")


class ControlledRegistry:
    def __init__(self):
        self.started = Event()
        self.release = Event()
        self.calls = 0

    def run(self, target):
        self.calls += 1
        self.started.set()
        if not self.release.wait(timeout=5):
            raise TimeoutError("Test did not release the synthetic job")
        return ScanResult(target={}, findings=[], summary={})


@pytest.mark.parametrize("code_first", [True, False])
def test_one_slot_is_shared_and_reusable(code_first):
    registry = ControlledRegistry()
    service = ScanService(registry=registry, max_concurrent=1)
    first, second = (service.scan_code, CODE), (service.scan_http, HTTP)
    if not code_first:
        first, second = second, first
    with ThreadPoolExecutor(max_workers=1) as executor:
        active = executor.submit(first[0], first[1])
        try:
            assert registry.started.wait(timeout=5)
            for _ in range(3):
                with pytest.raises(ScanCapacityError):
                    second[0](second[1])
            assert registry.calls == 1
        finally:
            registry.release.set()
        assert active.result(timeout=5).origin == "engine_generated"
    assert second[0](second[1]).origin == "engine_generated"
    assert registry.calls == 2


@pytest.mark.parametrize("stage", ["registry", "redaction"])
def test_failure_releases_slot_without_partial_result(stage):
    registry = ControlledRegistry()
    registry.release.set()
    service = ScanService(registry=registry, max_concurrent=1)
    failure = AnalysisLimitError("synthetic budget exhausted")
    fault = (
        patch.object(registry, "run", side_effect=failure)
        if stage == "registry"
        else patch("vulnscribe.services.protect_result", side_effect=failure)
    )
    with fault, pytest.raises(AnalysisLimitError, match="synthetic budget"):
        service.scan_code(CODE)
    assert service.scan_http(HTTP).origin == "engine_generated"
