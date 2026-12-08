<!-- Copyright (c) 2026 SMLIGHT -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# sparsehex

Sparse, interval-based Intel HEX library for Python 3.12+ with a Rust (PyO3) acceleration backend and a pure-Python fallback.

`sparsehex` stores firmware images as sorted, non-overlapping segments instead of a per-byte dictionary, and ships an `intelhex`-compatible facade for existing code.

## Features

- **Rust backend**: Intel HEX parsing and formatting run in a compiled PyO3 extension with the GIL released. A pure-Python implementation with identical behaviour is used when the extension is not available.
- **No runtime dependencies**: standard library only.
- **Sparse storage**: `Segment` list with binary-search insertion and lookup; touching and overlapping writes coalesce, later writes win.
- **Strict parsing**: I8HEX, I16HEX (extended segment) and I32HEX (extended linear) records, including `SSA (0x03)` and `SLA (0x05)` start-address records; malformed records and 32-bit address overflows raise `HexFormatError` with the line number. Matching `intelhex` and GNU `objcopy`, `ESA (0x02)` and `ELA (0x04)` resolve addresses linearly (`base + offset + i`), crossing 64 KiB and 1 MiB boundaries without wraparound.
- **`intelhex` compatibility**: `sparsehex.IntelHex` implements the common `intelhex.IntelHex` API (`tobinarray`, `tobinstr`, `tobinfile`, `gets`, `puts`, `start_addr`, `fromfile`, `tofile`, `dump`, `minaddr`, `maxaddr`, `addresses`, `segments`, `padding`, int and slice indexing).

## Installation

```bash
pip install sparsehex
```

## Quick Start

### Native SparseHex API

```python
from sparsehex import SparseHex

ih = SparseHex.from_file("firmware.hex")

print(f"Address extents: {ih.extents()}")
print(f"Total mapped bytes: {len(ih)}")

# Read a block, padding unmapped bytes with 0xFF
flash_data = ih.get_bytes(address=0x08000000, length=1024, default=0xFF)

# Overlay new bytes
ih.put_bytes(0x08000000, b"\x00\x01\x02\x03")

ih.write_file("output.hex")
```

### intelhex Compatibility

```python
from sparsehex import IntelHex

ih = IntelHex("firmware.hex")

min_addr = ih.minaddr()
max_addr = ih.maxaddr()
data_array = ih.tobinarray(start=min_addr, size=1024)

ih.tobinfile("firmware.bin")
```

## Development

```bash
uv venv && source .venv/bin/activate
uv pip install maturin
maturin develop --release --extras test
pytest                 # Rust backend and pure-Python fallback
pytest --pure-python   # whole suite with the extension blocked
cargo test --locked
```

## License

Copyright (c) 2026 SMLIGHT. Licensed under Apache-2.0. See [LICENSE](https://github.com/smlight-tech/sparsehex/blob/main/LICENSE).
