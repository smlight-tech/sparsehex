<!-- Copyright (c) 2026 SMLIGHT -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

## 0.9.0

Initial public release of `sparsehex`.

- **Rust/PyO3 `abi3-py312` acceleration backend (`sparsehex._accel`):** Fast interval-based Intel HEX parsing and formatting with the GIL released (`py.detach`).
- **Pure-Python zero-dependency fallback:** Standard-library implementation matching the native backend across I8HEX, I16HEX (`0x02` ESA), I32HEX (`0x04` ELA), and start-address records (`0x03` SSA, `0x05` SLA).
- **`sparsehex.IntelHex` compatibility layer:** Drop-in facade supporting `tobinarray`, `tobinstr`, `tobinfile`, `write_hex_file` (`eolstyle`, `byte_count`), `fromdict`/`todict`/`pydict` (including `start_addr`), `gets`/`puts`, `fromfile`/`tofile`, `dump`, and `int`/`slice` indexing, assignment, and deletion.
- **Typed Python 3.12+ packaging:** Ships `py.typed` and `.pyi` extension stubs for strict type checking on Python 3.12+.
