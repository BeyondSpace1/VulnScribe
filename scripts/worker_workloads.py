"""Linux in-process baseline with generated inputs only. No worker dispatch."""

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from vulnscribe.models import CodeScanRequest, HttpScanRequest
from vulnscribe.services import ScanService


def _request(kind, maximum):
    if kind == "python":
        # 10,000 simple assignments stay below the AST node budget.
        source = ("value = 1  #" + "x" * 37 + "\n") * (10000 if maximum else 100)
        return CodeScanRequest(filename="fixture.py", source=source, language="python")
    header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
    return HttpScanRequest(raw_response=header.ljust(200000 if maximum else 2000, "x"))


def _sample(kind, maximum, count):
    import resource

    service = ScanService()
    gate = Barrier(count, timeout=10)

    def scan():
        request = _request(kind, maximum)
        gate.wait()
        result = (service.scan_code(request) if kind == "python"
                  else service.scan_http(request))
        return len(request.model_dump_json().encode()), len(result.model_dump_json().encode())

    cpu = time.process_time()
    wall = time.monotonic()
    with ThreadPoolExecutor(max_workers=count) as pool:
        jobs = [pool.submit(scan) for _ in range(count)]
        sizes = [job.result() for job in jobs]
    return {
        "kind": kind,
        "maximum": maximum,
        "jobs": count,
        "sizes": sizes,
        "wall_ms": round((time.monotonic() - wall) * 1000, 2),
        "cpu_ms": round((time.process_time() - cpu) * 1000, 2),
        "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "final_fd_count": len(os.listdir("/proc/self/fd")) - 1,
    }


def main():
    cases = [(kind, maximum, count) for kind in ("python", "http")
             for maximum in (False, True) for count in (1, 2)]
    if sys.platform != "linux":
        raise SystemExit("Linux required")
    if sys.argv[1:]:
        for index, case in enumerate(cases):
            if sys.argv[1:] == [str(index)]:
                print(json.dumps(_sample(*case)))
                return
        raise SystemExit("Unknown fixture")
    for index in range(len(cases)):
        subprocess.run([sys.executable, "-B", "-m", "scripts.worker_workloads", str(index)],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
