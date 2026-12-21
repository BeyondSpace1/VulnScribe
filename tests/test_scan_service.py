from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from vulnscribe.models import CodeScanRequest, ScanResult
from vulnscribe.services import ScanCapacityError, ScanService


def test_capacity_rejection_and_release():
    entered = Event()
    release = Event()

    class Registry:
        def run(self, target):
            entered.set()
            assert release.wait(5)
            return ScanResult(target={"filename": target.filename}, findings=[], summary={})

    service = ScanService(Registry(), max_concurrent=1)
    request = CodeScanRequest(source="x = 1")
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(service.scan_code, request)
        try:
            assert entered.wait(5)
            with pytest.raises(ScanCapacityError):
                service.scan_code(request)
        finally:
            release.set()
        assert future.result(timeout=5).origin == "engine_generated"
    assert service.scan_code(request).origin == "engine_generated"


def test_capacity_released_after_failure():
    class Registry:
        def run(self, target):
            raise RuntimeError("synthetic failure")

    service = ScanService(Registry(), max_concurrent=1)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="synthetic failure"):
            service.scan_code(CodeScanRequest(source="x = 1"))
