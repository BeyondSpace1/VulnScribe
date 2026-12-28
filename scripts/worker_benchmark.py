"""Linux synthetic transport benchmark. Accepts no payload or command."""

import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def _sample():
    import resource

    from vulnscribe.security.worker_probe import probe

    start = time.monotonic_ns()
    probe()
    end = time.monotonic_ns()
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "start_ns": start,
        "end_ns": end,
        "wall_ms": round((end - start) / 1e6, 3),
        "cpu_ms": round((usage.ru_utime + usage.ru_stime) * 1000, 3),
        "peak_rss_kib": usage.ru_maxrss,
    }


def _fresh():
    # One measuring interpreter per probe keeps sibling resource counts separate.
    result = subprocess.run(
        [sys.executable, "-S", "-m", "scripts.worker_benchmark", "--sample"],
        check=True, capture_output=True, timeout=15, env={}, stdin=subprocess.DEVNULL,
    )
    return json.loads(result.stdout)


def benchmark():
    singles = [_fresh() for _ in range(5)]
    pairs = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for _ in range(3):
            jobs = [pool.submit(_fresh) for _ in range(2)]
            a, b = [job.result() for job in jobs]
            overlap = min(a["end_ns"], b["end_ns"]) - max(a["start_ns"], b["start_ns"])
            pairs.append({"overlap_ms": max(0, overlap) / 1e6, "samples": [a, b]})
    return {"single": singles, "paired": pairs}


if __name__ == "__main__":
    if sys.platform != "linux" or sys.argv[1:] not in ([], ["--sample"]):
        raise SystemExit("Run python -m scripts.worker_benchmark on Linux")
    print(json.dumps(_sample() if sys.argv[1:] else benchmark()))
