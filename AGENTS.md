<!-- Copyright (c) 2026 SMLIGHT -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SparseHex — Agent Guidelines & Rules

## 1. Repository Scope

- **Primary Repository**: All development occurs in `sparsehex`.
- **Package Identity**: Standalone, high-performance, zero-dependency Intel HEX library named `sparsehex`.
- **Dual-Backend Architecture**: Rust (PyO3) extension `sparsehex._accel` with a pure-Python fallback that must behave identically.

## 2. Python Standards

- **Python Version**: Target Python >= 3.12. Use `uv` for virtual environment and dependency management.
- **Formatting & Linting**: Adhere to Ruff standards (100 character line length, `ruff check`, `ruff format`).
- **Type Checking**: Strict type annotations with `py.typed` marker and `.pyi` stubs for native extensions.
- **Dependencies**: Zero runtime dependencies. Optional test dependencies: `pytest`, `intelhex`, `hypothesis`.

## 3. Code Quality & Anti-Patterns

- **No Blanket Exception Swallowing**: Catch only specific, documented boundary exceptions. Raise meaningful `HexFormatError` or `ValueError` with line numbers and byte context.
- **No Speculative Fallback Chains**: Access fields and formats directly according to the Intel HEX specification (I8HEX, I16HEX, I32HEX).
- **No Normalization Bloat**: Keep data structures lean. Avoid unnecessary copying or generic conversion wrappers.
- **Clean Error Surfacing**: All malformed hex records (checksum, length, character validation) must raise clear `HexFormatError`.
- **Free-Threading & Concurrency**: Release the GIL (`py.detach`) only over immutable `bytes` or owned copies; no `unsafe` buffer aliasing.

## 4. Testing & Verification

- **Framework**: `pytest` and `cargo test --locked`.
- **Version**: `Cargo.toml` is the only version source; `__version__` comes from package metadata.
- **Pure Python Fallback**: `pytest --pure-python` blocks `_accel`; the whole suite must pass in that mode. Without the flag a missing extension fails the backend tests.
- **IntelHex Parity**: Parity tests verify byte-for-byte fidelity with `intelhex.IntelHex` on multi-segment synthetic firmware images.
- **Coverage**: Complete coverage of interval coalescing, overlapping segments, gaps, and address bounds.

## 5. Git & Workflow

- **Commit Messages**: Do not prefix commits with `feat/fix/chore`. Use subsystem tags (e.g., `core: ...`, `accel: ...`, `compat: ...`, `ci: ...`, `tests: ...`).
- **Push Policy**: Never push to a remote repository without explicit user review and permission each time.
