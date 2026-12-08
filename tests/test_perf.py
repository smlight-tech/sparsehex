# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import time
from pathlib import Path

import pytest

from sparsehex import SparseHex, core

SAMPLE_HEX = Path(__file__).parent / "data" / "synthetic_large_ela.hex"


@pytest.mark.benchmark
def test_parsing_throughput_benchmark(accel, monkeypatch):
    content = SAMPLE_HEX.read_bytes()
    size_mb = len(content) / (1024 * 1024)

    monkeypatch.setattr(core, "HAS_ACCEL", True)
    start_t = time.perf_counter()
    sh_rust = SparseHex.from_bytes(content)
    rust_duration = time.perf_counter() - start_t

    monkeypatch.setattr(core, "HAS_ACCEL", False)
    start_t = time.perf_counter()
    sh_py = SparseHex.from_bytes(content)
    py_duration = time.perf_counter() - start_t

    assert sh_rust.segments == sh_py.segments
    print(
        f"\n[Benchmark] File: {SAMPLE_HEX.name} ({size_mb:.2f} MB)\n"
        f"  Rust Backend:   {rust_duration * 1000:.2f} ms ({size_mb / rust_duration:.2f} MB/s)\n"
        f"  Pure Python:    {py_duration * 1000:.2f} ms ({size_mb / py_duration:.2f} MB/s)\n"
        f"  Acceleration:   {py_duration / rust_duration:.2f}x faster"
    )
    assert rust_duration < py_duration
