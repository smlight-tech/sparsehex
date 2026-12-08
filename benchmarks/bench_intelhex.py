# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import argparse
import gc
import io
import random
import statistics
import time
from pathlib import Path

import intelhex

import sparsehex.core
from sparsehex import SparseHex
from sparsehex.compat import IntelHex as CompatIntelHex

DATA_DIR = Path(__file__).parent.parent / "tests" / "data"
DEFAULT_DATASETS = [DATA_DIR / "synthetic_large_ela.hex", DATA_DIR / "synthetic_sparse_pages.hex"]


def get_stats(times, file_size=None):
    if not times:
        return {}

    times = sorted(times)
    n = len(times)

    t_min = times[0]
    t_max = times[-1]
    t_mean = statistics.mean(times)
    t_median = statistics.median(times)
    t_std = statistics.stdev(times) if n > 1 else 0.0

    p95_idx = int(0.95 * n)
    p99_idx = int(0.99 * n)
    t_p95 = times[p95_idx]
    t_p99 = times[p99_idx]
    jitter = t_p95 - t_median

    throughput = (file_size / (1024 * 1024)) / t_median if file_size and t_median > 0 else 0.0

    return {
        "Min": t_min,
        "Median": t_median,
        "Mean": t_mean,
        "Max": t_max,
        "P95": t_p95,
        "P99": t_p99,
        "StdDev": t_std,
        "Jitter": jitter,
        "Throughput": throughput,
    }


def print_table(title, results, base_key="Legacy"):
    print(f"\n### {title}\n")
    headers = [
        "Implementation",
        "Median (ms)",
        "Min (ms)",
        "Max (ms)",
        "P95 (ms)",
        "P99 (ms)",
        "StdDev (ms)",
        "Jitter (ms)",
        "Throughput (MB/s)",
        "Speedup",
    ]
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join(["---"] * len(headers)) + " |")

    base_median = results.get(base_key, {}).get("Median", 1.0)

    for name, stats in results.items():
        if not stats:
            continue
        med_ms = stats["Median"] * 1000
        min_ms = stats["Min"] * 1000
        max_ms = stats["Max"] * 1000
        p95_ms = stats["P95"] * 1000
        p99_ms = stats["P99"] * 1000
        std_ms = stats["StdDev"] * 1000
        jit_ms = stats["Jitter"] * 1000
        tp = stats.get("Throughput", 0.0)
        speedup = base_median / stats["Median"] if stats["Median"] > 0 else 0.0

        row = [
            name,
            f"{med_ms:.3f}",
            f"{min_ms:.3f}",
            f"{max_ms:.3f}",
            f"{p95_ms:.3f}",
            f"{p99_ms:.3f}",
            f"{std_ms:.3f}",
            f"{jit_ms:.3f}",
            f"{tp:.2f}" if tp > 0 else "-",
            f"{speedup:.2f}x",
        ]
        print("| " + " | ".join(row) + " |")
    print()


def run_benchmark(workload_func, iterations=50, warmup=5):
    for _ in range(warmup):
        workload_func()

    times = []
    for _ in range(iterations):
        gc.collect()
        gc.disable()
        start = time.perf_counter()
        workload_func()
        end = time.perf_counter()
        gc.enable()
        times.append(end - start)

    return times


def main():
    parser = argparse.ArgumentParser(description="Benchmark sparsehex against intelhex.")
    parser.add_argument("paths", nargs="*", type=Path, default=DEFAULT_DATASETS)
    parser.add_argument("--iterations", type=int, default=50)
    parser.add_argument("--warmup", type=int, default=5)
    args = parser.parse_args()
    iterations, warmup = args.iterations, args.warmup

    for path in args.paths:
        content = path.read_bytes()
        file_size = len(content)
        print(f"\n## Dataset: {path.name} ({file_size / 1024:.1f} KB)")

        parse_results = {}

        def parse_legacy(p=str(path)):
            return intelhex.IntelHex(p)

        def parse_rust(c=content):
            sparsehex.core.HAS_ACCEL = True
            return SparseHex.from_bytes(c)

        def parse_py(c=content):
            sparsehex.core.HAS_ACCEL = False
            return SparseHex.from_bytes(c)

        def parse_compat(p=path):
            sparsehex.core.HAS_ACCEL = True
            return CompatIntelHex(p)

        parse_results["Legacy"] = get_stats(
            run_benchmark(parse_legacy, iterations, warmup), file_size
        )
        parse_results["SparseHex (Rust)"] = get_stats(
            run_benchmark(parse_rust, iterations, warmup), file_size
        )
        parse_results["SparseHex (Py)"] = get_stats(
            run_benchmark(parse_py, iterations, warmup), file_size
        )
        parse_results["Compat IntelHex"] = get_stats(
            run_benchmark(parse_compat, iterations, warmup), file_size
        )

        print_table("Parsing / Deserialization", parse_results)

        serialize_results = {}

        leg_ih = intelhex.IntelHex(str(path))
        rust_ih = SparseHex.from_bytes(content)
        compat_ih = CompatIntelHex(path)

        def ser_legacy(leg=leg_ih):
            f = io.StringIO()
            leg.write_hex_file(f)

        def ser_rust(rust=rust_ih):
            sparsehex.core.HAS_ACCEL = True
            return rust.to_bytes()

        def ser_compat(compat=compat_ih):
            sparsehex.core.HAS_ACCEL = True
            f = io.StringIO()
            compat.write_hex_file(f)

        serialize_results["Legacy"] = get_stats(
            run_benchmark(ser_legacy, iterations, warmup), file_size
        )
        serialize_results["SparseHex (Rust)"] = get_stats(
            run_benchmark(ser_rust, iterations, warmup), file_size
        )
        serialize_results["Compat IntelHex"] = get_stats(
            run_benchmark(ser_compat, iterations, warmup), file_size
        )

        print_table("Serialization / Export", serialize_results)

        bin_results = {}

        def bin_legacy(leg=leg_ih):
            return leg.tobinarray()

        def bin_compat(compat=compat_ih):
            return compat.tobinarray()

        bin_results["Legacy"] = get_stats(run_benchmark(bin_legacy, iterations, warmup), file_size)
        bin_results["Compat IntelHex"] = get_stats(
            run_benchmark(bin_compat, iterations, warmup), file_size
        )

        print_table("Binary Array Generation", bin_results)

        slice_results = {}

        addr_start = leg_ih.minaddr()

        def slice_legacy(leg=leg_ih, start=addr_start):
            return leg[start : start + 65536]

        def slice_compat(compat=compat_ih, start=addr_start):
            return compat[start : start + 65536]

        slice_results["Legacy"] = get_stats(run_benchmark(slice_legacy, iterations, warmup))
        slice_results["Compat IntelHex"] = get_stats(
            run_benchmark(slice_compat, iterations, warmup)
        )

        print_table("Slicing (64KB)", slice_results)

        lookup_results = {}

        min_addr = leg_ih.minaddr()
        max_addr = leg_ih.maxaddr()
        random.seed(42)
        addrs = [random.randint(min_addr, max_addr) for _ in range(10000)]

        def lookup_legacy(leg=leg_ih, target_addrs=addrs):
            for a in target_addrs:
                _ = leg[a]

        def lookup_compat(compat=compat_ih, target_addrs=addrs):
            for a in target_addrs:
                _ = compat[a]

        lookup_results["Legacy"] = get_stats(run_benchmark(lookup_legacy, iterations, warmup))
        lookup_results["Compat IntelHex"] = get_stats(
            run_benchmark(lookup_compat, iterations, warmup)
        )

        print_table("Random Byte Lookups (10k)", lookup_results)


if __name__ == "__main__":
    main()
