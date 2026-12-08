# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0
"""Print RUSTFLAGS with --remap-path-prefix for reproducible, leak-free wheels."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path


def _home_dir(variable: str, default_name: str) -> Path:
    value = os.environ.get(variable)
    return Path(value) if value else Path.home() / default_name


def prefixes() -> list[tuple[Path, str]]:
    found = [
        (Path.home(), "home"),
        (Path(__file__).resolve().parent.parent, "sparsehex"),
        (_home_dir("CARGO_HOME", ".cargo"), "cargo"),
        (_home_dir("RUSTUP_HOME", ".rustup"), "rustup"),
    ]
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        found.append((Path(target), "target"))
    # rustc applies the last matching prefix, so nested paths must follow parents.
    return sorted(((p.resolve(), label) for p, label in found), key=lambda item: len(str(item[0])))


def main() -> None:
    flags = os.environ.get("RUSTFLAGS", "").split()
    for path, label in prefixes():
        if any(ch.isspace() for ch in str(path)):
            sys.exit(f"cannot remap {path}: RUSTFLAGS splits on whitespace")
        flags.append(f"--remap-path-prefix={path}={label}")
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(newline="\n")
    sys.stdout.write(" ".join(flags) + "\n")


if __name__ == "__main__":
    main()
