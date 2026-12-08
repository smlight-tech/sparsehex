# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""sparsehex: High-performance, memory-efficient sparse Intel HEX library."""

from importlib.metadata import version

from sparsehex.compat import IntelHex
from sparsehex.core import HexFormatError, RecordType, Segment, SparseHex

__version__ = version("sparsehex")
__all__ = [
    "HexFormatError",
    "IntelHex",
    "RecordType",
    "Segment",
    "SparseHex",
]
