# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import tomllib
from pathlib import Path

import sparsehex

CARGO_TOML = Path(__file__).parent.parent / "Cargo.toml"


def test_version_matches_cargo_manifest():
    cargo = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
    assert sparsehex.__version__ == cargo["package"]["version"]
