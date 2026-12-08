# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

from sparsehex import SparseHex


def test_disjoint_gaps():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"\xaa" * 16)
    sh.put_bytes(0x2000, b"\xbb" * 16)

    assert len(sh.segments) == 2
    assert sh.extents() == [(0x1000, 0x1010), (0x2000, 0x2010)]
    assert sh.get_bytes(0x1010, 0x0FF0) is None
    assert sh.get_bytes(0x1010, 0x0FF0, default=0xFF) == b"\xff" * 0x0FF0


def test_exact_abutment():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"\xaa" * 16)
    sh.put_bytes(0x1010, b"\xbb" * 16)

    assert len(sh.segments) == 1
    assert sh.extents() == [(0x1000, 0x1020)]
    assert sh.get_bytes(0x1000, 32) == b"\xaa" * 16 + b"\xbb" * 16


def test_precedence_and_overwriting():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"\x00" * 0x40)
    sh.put_bytes(0x1010, b"\xff" * 0x10)

    assert len(sh.segments) == 1
    assert sh.extents() == [(0x1000, 0x1040)]
    assert sh[0x1000:0x1010] == b"\x00" * 0x10
    assert sh[0x1010:0x1020] == b"\xff" * 0x10
    assert sh[0x1020:0x1040] == b"\x00" * 0x20


def test_interval_bridging_and_precedence():
    hex_map = SparseHex()
    hex_map.put_bytes(0x1000, b"\xaa" * 16)
    hex_map.put_bytes(0x1020, b"\xbb" * 16)
    hex_map.put_bytes(0x1040, b"\xcc" * 16)

    hex_map.put_bytes(0x1008, b"\x11" * 0x40)

    assert len(hex_map.segments) == 1
    assert hex_map.segments[0].address == 0x1000
    assert hex_map.segments[0].end == 0x1050
    assert hex_map[0x1000:0x1008] == b"\xaa" * 8
    assert hex_map[0x1008:0x1048] == b"\x11" * 0x40
    assert hex_map[0x1048:0x1050] == b"\xcc" * 8
