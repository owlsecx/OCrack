from __future__ import annotations

import time
from typing import Dict

from .hashing import compute_hash

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  BENCHMARK                                                                   ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def benchmark(duration: float = 3.0) -> Dict[str, float]:
    """Benchmark hashing speed for each algorithm."""
    results: Dict[str, float] = {}
    test_data = b"BenchmarkPassword1234!"
    algos = ["md5", "sha1", "sha256", "sha512", "sha3_256", "ntlm", "blake2b"]
    for algo in algos:
        count = 0
        end = time.time() + duration
        while time.time() < end:
            compute_hash.__wrapped__(algo, "BenchmarkPassword1234!")
            count += 1
        results[algo] = round(count / duration / 1000, 1)  # k/s
    return results


