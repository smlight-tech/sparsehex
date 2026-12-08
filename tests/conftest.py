# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import sys
from collections.abc import Sequence
from importlib.abc import MetaPathFinder
from importlib.machinery import ModuleSpec
from types import ModuleType

import pytest


class _BlockAccel(MetaPathFinder):
    def find_spec(
        self, fullname: str, path: Sequence[str] | None, target: ModuleType | None = None
    ) -> ModuleSpec | None:
        if fullname == "sparsehex._accel":
            raise ModuleNotFoundError(f"No module named {fullname!r}", name=fullname)
        return None


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--pure-python",
        action="store_true",
        help="Block sparsehex._accel so the whole suite runs on the pure-Python fallback.",
    )


def pytest_configure(config: pytest.Config) -> None:
    if config.getoption("--pure-python"):
        sys.meta_path.insert(0, _BlockAccel())


def _require_accel(config: pytest.Config) -> ModuleType:
    if config.getoption("--pure-python"):
        pytest.skip("compiled backend blocked by --pure-python")
    from sparsehex import core

    if not core.HAS_ACCEL:
        pytest.fail("sparsehex._accel is not built: run `maturin develop` or pass --pure-python")
    from sparsehex import _accel

    return _accel


@pytest.fixture(scope="session")
def accel(request: pytest.FixtureRequest) -> ModuleType:
    """The compiled extension module."""
    return _require_accel(request.config)


@pytest.fixture(params=[True, False], ids=["rust_backend", "pure_python"])
def backend(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    """Run a test once on the Rust backend and once on the pure-Python fallback."""
    from sparsehex import core

    if request.param:
        _require_accel(request.config)
    monkeypatch.setattr(core, "HAS_ACCEL", request.param)
    return request.param
