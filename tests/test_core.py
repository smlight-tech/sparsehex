# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import array
import ctypes
import importlib
import sys
from importlib.abc import MetaPathFinder

import pytest

from sparsehex import HexFormatError, Segment, SparseHex, core


def test_segment_properties():
    seg = Segment(address=0x1000, data=bytearray(b"\x01\x02\x03\x04"))
    assert seg.address == 0x1000
    assert seg.end == 0x1004
    assert len(seg.data) == 4


def test_sparse_hex_init_validation():
    with pytest.raises(ValueError, match="record_size"):
        SparseHex(record_size=0)
    with pytest.raises(ValueError, match="record_size"):
        SparseHex(record_size=256)
    sh = SparseHex(record_size=32)
    assert sh.record_size == 32
    assert len(sh) == 0
    with pytest.raises(ValueError, match="empty"):
        _ = sh.min_address
    with pytest.raises(ValueError, match="empty"):
        _ = sh.max_address
    with pytest.raises(ValueError, match="empty"):
        _ = sh.minaddr()
    with pytest.raises(ValueError, match="empty"):
        _ = sh.maxaddr()


def test_interval_coalescing_and_overlaps():
    sh = SparseHex()

    sh.put_bytes(100, b"0123456789")
    sh.put_bytes(200, b"ABCDEFGHIJ")
    assert len(sh.segments) == 2
    assert sh.extents() == [(100, 110), (200, 210)]
    assert len(sh) == 20

    sh.put_bytes(110, b"abcdefghij")
    assert len(sh.segments) == 2
    assert sh.extents() == [(100, 120), (200, 210)]
    assert sh.get_bytes(100, 20) == b"0123456789abcdefghij"

    sh.put_bytes(80, b"PRE" + b"X" * 17)
    assert len(sh.segments) == 2
    assert sh.extents() == [(80, 120), (200, 210)]

    sh.put_bytes(90, b"OVERR")
    assert sh.get_bytes(88, 7) == b"XXOVERR"
    assert sh.extents() == [(80, 120), (200, 210)]

    bridge_data = b"B" * (205 - 115)
    sh.put_bytes(115, bridge_data)
    assert len(sh.segments) == 1
    assert sh.extents() == [(80, 210)]
    assert sh.min_address == 80
    assert sh.max_address == 210
    assert len(sh) == 130


def test_gap_handling_and_get_bytes():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"\xaa" * 16)
    sh.put_bytes(0x2000, b"\xbb" * 16)

    assert sh.get_bytes(0x1500, 10) is None
    assert sh.get_bytes(0x1008, 16) is None

    padded = sh.get_bytes(0x1008, 16, default=0xFF)
    assert padded == b"\xaa" * 8 + b"\xff" * 8

    gap_data = sh.get_bytes(0x1000, 0x1010, default=0x00)
    assert gap_data[:16] == b"\xaa" * 16
    assert gap_data[16:0x1000] == b"\x00" * (0x1000 - 16)
    assert gap_data[0x1000:0x1010] == b"\xbb" * 16

    assert sh.get_bytes(0x1000, 0) == b""
    with pytest.raises(ValueError, match="negative"):
        sh.get_bytes(-1, 10)
    with pytest.raises(ValueError, match="negative"):
        sh.get_bytes(0x1000, -5)


def test_dict_and_slice_indexing():
    sh = SparseHex()
    sh[0x100] = 0x55
    assert sh[0x100] == 0x55
    assert 0x100 in sh
    assert 0x101 not in sh

    with pytest.raises(KeyError):
        _ = sh[0x101]

    sh[0x100:0x104] = b"\x10\x20\x30\x40"
    assert sh[0x100:0x104] == b"\x10\x20\x30\x40"
    assert sh[0x101:0x103] == b"\x20\x30"

    with pytest.raises(KeyError):
        _ = sh[0x0FE:0x102]

    with pytest.raises(ValueError):
        _ = sh[-1]
    with pytest.raises(ValueError):
        sh[-1] = 0
    with pytest.raises(ValueError):
        _ = sh[-5:10]
    with pytest.raises(ValueError):
        _ = sh[10:20:2]


def test_items_and_repr():
    sh = SparseHex()
    sh.put_bytes(10, b"\x01\x02")
    sh.put_bytes(20, b"\x03")
    items = list(sh.items())
    assert items == [(10, 1), (11, 2), (20, 3)]
    rep = repr(sh)
    assert "segments=2" in rep
    assert "mapped_bytes=3" in rep


def test_parse_valid_records():
    hex_data = b":020000040800F2\r\n:10010000214601360121470136003E030040000030\r\n:00000001FF\r\n"
    sh = SparseHex.from_bytes(hex_data)
    assert sh.min_address == 0x08000100
    assert sh.max_address == 0x08000110
    assert sh.get_bytes(0x08000100, 16) == bytes.fromhex("214601360121470136003E0300400000")


def test_parse_errors():
    with pytest.raises(HexFormatError, match="prefix"):
        SparseHex.from_bytes(b"10010000214601360121470136003E03004000002F\r\n")

    with pytest.raises(HexFormatError, match="Checksum|checksum"):
        SparseHex.from_bytes(b":10010000214601360121470136003E0300400000EE\r\n")

    with pytest.raises(HexFormatError):
        SparseHex.from_bytes(b":10010000ZZ4601360121470136003E03004000002F\r\n")

    with pytest.raises(HexFormatError, match="Length mismatch|length"):
        SparseHex.from_bytes(b":10010000214601360121470136003E030040002F\r\n")

    with pytest.raises(HexFormatError, match="truncated|prefix|malformed"):
        SparseHex.from_bytes(b":1001\r\n")

    with pytest.raises(HexFormatError, match="(?i)odd|character|even number|malformed"):
        SparseHex.from_bytes(b":10010000123\r\n")

    with pytest.raises(HexFormatError, match="(?i)trailing|characters|length mismatch|malformed"):
        SparseHex.from_bytes(b":00000001FF00\r\n")


def test_roundtrip_export_and_64kb_page_boundary():
    sh = SparseHex(record_size=16)
    addr = 0x0000FFF8
    test_data = b"0123456789ABCDEF"
    sh.put_bytes(addr, test_data)

    exported_hex = sh.to_bytes()
    sh_reloaded = SparseHex.from_bytes(exported_hex)
    assert sh_reloaded.min_address == addr
    assert sh_reloaded.get_bytes(addr, len(test_data)) == test_data


def test_address_overflow_guard():
    sh = SparseHex()
    with pytest.raises(ValueError):
        sh.put_bytes(-10, b"data")


def test_pure_python_fallback(monkeypatch):
    """Ensure parser and formatter function completely when native acceleration is disabled."""
    monkeypatch.setattr(core, "HAS_ACCEL", False)

    hex_data = b":020000040800F2\r\n:10010000214601360121470136003E030040000030\r\n:00000001FF\r\n"
    sh = SparseHex.from_bytes(hex_data)
    assert sh.min_address == 0x08000100
    assert sh.get_bytes(0x08000100, 16) == bytes.fromhex("214601360121470136003E0300400000")

    exported = sh.to_bytes()
    sh2 = SparseHex.from_bytes(exported)
    assert sh2.get_bytes(0x08000100, 16) == sh.get_bytes(0x08000100, 16)


def test_from_bytes_types(backend):
    hex_data = b":020000040800F2\r\n:10010000214601360121470136003E030040000030\r\n:00000001FF\r\n"
    expected = bytes.fromhex("214601360121470136003E0300400000")

    sh_bytes = SparseHex.from_bytes(hex_data)
    assert sh_bytes.get_bytes(0x08000100, 16) == expected

    sh_str = SparseHex.from_bytes(hex_data.decode("ascii"))
    assert sh_str.get_bytes(0x08000100, 16) == expected

    sh_mv = SparseHex.from_bytes(memoryview(hex_data))
    assert sh_mv.get_bytes(0x08000100, 16) == expected


def test_maxaddr_upper_bound():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"abcd")
    assert sh.maxaddr() == 0x1003


def test_out_of_order_and_overlapping_records(backend):
    hex_data = (
        b":020000040FE00B\r\n"
        b":10002000544553543031000000000000000000002F\r\n"
        b":020000040FE00B\r\n"
        b":02000C0096005C\r\n"
        b":00000001FF\r\n"
    )
    sh = SparseHex.from_bytes(hex_data)
    assert len(sh.segments) == 2
    assert sh.segments[0].address == 0x0FE0000C
    assert sh.segments[1].address == 0x0FE00020

    ud = sh.get_region(0x0FE00000, 1024, fill=0xFF)
    assert ud is not None
    assert len(ud) == 1024
    assert ud[0x0C:0x0E] == b"\x96\x00"
    assert ud[0x20:0x30] == b"TEST01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    assert ud[0:12] == b"\xff" * 12

    hex_overlap = (
        b":020000040800F2\r\n"
        b":1001000041414141414141414141414141414141DF\r\n"
        b":0401040042424242EF\r\n"
        b":00000001FF\r\n"
    )
    sh_ov = SparseHex.from_bytes(hex_overlap)
    assert len(sh_ov.segments) == 1
    assert sh_ov.segments[0].address == 0x08000100
    assert bytes(sh_ov.segments[0].data) == b"AAAA" + b"BBBB" + b"AAAAAAAA"


def test_region_api():
    sh = SparseHex()
    assert sh.has_data(0x1000, 100) is False
    assert sh.get_region(0x1000, 100) is None
    assert sh.get_region(0x1000, 0) == b""

    with pytest.raises(ValueError):
        sh.get_region(0x1000, -1)

    with pytest.raises(ValueError):
        sh.get_region(0x1000, 10, fill=256)

    with pytest.raises(ValueError):
        sh.get_bytes(0x1000, 10, default=256)

    sh.put_bytes(0x1000, b"0123456789")
    assert sh.has_data(0x1000, 10) is True
    assert sh.has_data(0x0FF0, 20) is True
    assert sh.has_data(0x1009, 10) is True
    assert sh.has_data(0x0800, 10) is False
    assert sh.has_data(0x2000, 10) is False

    reg = sh.get_region(0x0FF8, 20, fill=0xFF)
    assert reg is not None
    assert len(reg) == 20
    assert reg == b"\xff" * 8 + b"0123456789" + b"\xff" * 2

    sh.put_bytes(0x2000, b"0123456789")
    sh.delete_region(0x2003, 4)
    assert sh.has_data(0x2003, 4) is False
    assert sh.get_bytes(0x2000, 3) == b"012"
    assert sh.get_bytes(0x2007, 3) == b"789"

    sh.delete_region(0x1000, 10)
    assert sh.has_data(0x1000, 10) is False
    assert sh.get_region(0x1000, 10) is None


def test_delete_region_adjacent_boundary_preserves_untouched_segment():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"A" * 16)
    sh.put_bytes(0x1010, b"B" * 16)
    assert sh.extents() == [(0x1000, 0x1020)]

    sh.delete_region(0x1000, 16)
    assert sh.extents() == [(0x1010, 0x1020)]
    assert sh.get_bytes(0x1010, 16) == b"B" * 16
    assert sh.has_data(0x1000, 16) is False


def test_delete_region_gap_boundary():
    sh = SparseHex()
    sh.put_bytes(0x1010, b"B" * 16)

    sh.delete_region(0x1000, 16)
    assert sh.extents() == [(0x1010, 0x1020)]
    assert sh.get_bytes(0x1010, 16) == b"B" * 16


def test_delete_region_multi_segment_span():
    sh = SparseHex()
    sh.put_bytes(0x1000, b"A" * 16)
    sh.put_bytes(0x1020, b"B" * 16)
    sh.put_bytes(0x1040, b"C" * 16)

    sh.delete_region(0x1008, 0x40)
    assert sh.extents() == [(0x1000, 0x1008), (0x1048, 0x1050)]
    assert sh.get_bytes(0x1000, 8) == b"A" * 8
    assert sh.get_bytes(0x1048, 8) == b"C" * 8
    assert sh.has_data(0x1008, 0x40) is False


def test_reverse_order_hex_records(backend):
    hex_data = (
        b":020000040800F2\r\n"
        b":04030000333333332D\r\n"
        b":040200002222222272\r\n"
        b":0401000011111111B7\r\n"
        b":00000001FF\r\n"
    )
    sh = SparseHex.from_bytes(hex_data)
    assert len(sh.segments) == 3
    assert sh.segments[0].address == 0x08000100
    assert bytes(sh.segments[0].data) == b"\x11\x11\x11\x11"
    assert sh.segments[1].address == 0x08000200
    assert bytes(sh.segments[1].data) == b"\x22\x22\x22\x22"
    assert sh.segments[2].address == 0x08000300
    assert bytes(sh.segments[2].data) == b"\x33\x33\x33\x33"


def test_put_bytes_and_setitem_non_byte_buffers():
    words = array.array("H", [0x1234, 0x5678])
    raw = words.tobytes()
    assert len(raw) == 4

    sh = SparseHex()
    sh.put_bytes(0x100, words)
    assert sh.extents() == [(0x100, 0x104)]
    assert sh.get_bytes(0x100, 4) == raw

    suffix = array.array("H", [0x9ABC])
    sh.put_bytes(0x104, suffix)
    assert sh.extents() == [(0x100, 0x106)]
    assert sh.get_bytes(0x100, 6) == raw + suffix.tobytes()

    overlay = array.array("H", [0xDEAD, 0xBEEF])
    sh.put_bytes(0x101, overlay)
    assert sh.extents() == [(0x100, 0x106)]
    assert sh.get_bytes(0x100, 6) == raw[:1] + overlay.tobytes() + suffix.tobytes()[1:]

    sh[0x200:0x204] = words
    assert sh.get_bytes(0x200, 4) == raw
    with pytest.raises(ValueError, match="Slice length"):
        sh[0x200:0x202] = words

    strided = memoryview(b"01234567")[::2]
    sh.put_bytes(0x300, strided)
    assert sh.get_bytes(0x300, 4) == b"0246"
    sh[0x310:0x314] = strided
    assert sh.get_bytes(0x310, 4) == b"0246"

    empty_nd = ((ctypes.c_uint16 * 2) * 0)()
    sh.put_bytes(0x400, empty_nd)
    assert 0x400 not in sh
    sh[0x400:0x400] = empty_nd
    assert 0x400 not in sh


def test_rejects_bool_as_integer():
    with pytest.raises(ValueError, match="record_size"):
        SparseHex(record_size=True)
    with pytest.raises(ValueError, match="record_size"):
        SparseHex(record_size=False)

    sh = SparseHex()
    sh.put_bytes(0, b"\x11\x22")
    assert (True in sh) is False
    assert (False in sh) is False

    with pytest.raises(TypeError):
        _ = sh[True]
    with pytest.raises(TypeError):
        sh[True] = 0x33
    with pytest.raises(ValueError):
        sh[0] = True
    with pytest.raises(ValueError, match="record_size"):
        sh.to_bytes(record_size=True)

    with pytest.raises(TypeError):
        sh.put_bytes(True, b"\x01")
    with pytest.raises(TypeError):
        sh.put_bytes(False, b"")

    with pytest.raises(TypeError):
        sh.get_bytes(True, 1)
    with pytest.raises(TypeError):
        sh.get_bytes(0, True)
    with pytest.raises(TypeError):
        sh.get_bytes(0, 1, default=True)
    with pytest.raises(TypeError):
        sh.get_bytes(0, 0, default=False)

    with pytest.raises(TypeError):
        sh.get_region(True, 1)
    with pytest.raises(TypeError):
        sh.get_region(0, True)
    with pytest.raises(TypeError):
        sh.get_region(0, 1, fill=True)
    with pytest.raises(TypeError):
        sh.get_region(0, 0, fill=False)

    with pytest.raises(TypeError):
        sh.has_data(True, 1)
    with pytest.raises(TypeError):
        sh.has_data(0, True)

    with pytest.raises(TypeError):
        sh.delete_region(True, 1)
    with pytest.raises(TypeError):
        sh.delete_region(0, True)

    for bad_slice in (slice(False, 2), slice(0, True), slice(0, 2, True)):
        with pytest.raises(TypeError):
            _ = sh[bad_slice]
        with pytest.raises(TypeError):
            sh[bad_slice] = b"\x01\x02"


def test_write_file_record_size(backend, tmp_path):
    sh = SparseHex(record_size=16)
    sh.put_bytes(0x100, b"\x01\x02\x03\x04\x05\x06")

    custom_path = tmp_path / "custom.hex"
    sh.write_file(custom_path, record_size=4)
    assert sh.record_size == 16
    assert custom_path.read_bytes() == (
        b":0401000001020304F1\r\n:020104000506EE\r\n:00000001FF\r\n"
    )

    default_path = tmp_path / "default.hex"
    sh.write_file(default_path)
    assert default_path.read_bytes() == b":06010000010203040506E4\r\n:00000001FF\r\n"

    for bad_size in (True, False, 0, 256):
        with pytest.raises(ValueError, match="record_size"):
            sh.write_file(custom_path, record_size=bad_size)


@pytest.mark.parametrize("bad_size", [0, -1, 256])
def test_to_bytes_validates_mutated_record_size(backend, bad_size):
    sh = SparseHex()
    sh.put_bytes(0x100, b"\xaa\xbb")
    sh.record_size = bad_size
    with pytest.raises(ValueError, match="record_size"):
        sh.to_bytes()


def test_from_bytes_rejects_non_ascii_str(backend):
    with pytest.raises(HexFormatError, match="Non-ASCII"):
        SparseHex.from_bytes(":00000001FF\u00e9")


def test_accel_import_error_propagation(monkeypatch):
    class _FailAccel(MetaPathFinder):
        def __init__(self, exc: BaseException) -> None:
            self._exc = exc

        def find_spec(self, fullname, path, target=None):
            if fullname == "sparsehex._accel":
                raise self._exc

    saved_pkg = sys.modules["sparsehex"]
    saved_core = sys.modules["sparsehex.core"]
    saved_accel = sys.modules.get("sparsehex._accel")

    def reload_with(exc: BaseException):
        finder = _FailAccel(exc)
        monkeypatch.setattr(sys, "meta_path", [finder, *sys.meta_path])
        sys.modules.pop("sparsehex._accel", None)
        sys.modules.pop("sparsehex.core", None)
        return importlib.import_module("sparsehex.core")

    try:
        with pytest.raises(ImportError, match="broken shared library"):
            reload_with(ImportError("broken shared library"))

        with pytest.raises(ModuleNotFoundError, match="missing_dep"):
            reload_with(ModuleNotFoundError("No module named 'missing_dep'", name="missing_dep"))

        fallback = reload_with(
            ModuleNotFoundError("No module named 'sparsehex._accel'", name="sparsehex._accel")
        )
        assert fallback.HAS_ACCEL is False
        assert fallback.fast_parse_hex is None
        assert fallback.fast_format_hex is None
    finally:
        sys.modules["sparsehex.core"] = saved_core
        saved_pkg.core = saved_core
        if saved_accel is not None:
            sys.modules["sparsehex._accel"] = saved_accel
        else:
            sys.modules.pop("sparsehex._accel", None)


def test_from_bytes_and_file_require_eof(backend, tmp_path):
    truncated = b":0100000055AA\r\n"
    complete = b":0100000055AA\r\n:00000001FF\r\n"

    assert SparseHex.from_bytes(truncated).get_bytes(0, 1) == b"\x55"
    assert SparseHex.from_bytes(complete, require_eof=True).get_bytes(0, 1) == b"\x55"

    with pytest.raises(HexFormatError, match="EOF"):
        SparseHex.from_bytes(truncated, require_eof=True)
    with pytest.raises(HexFormatError, match="EOF"):
        SparseHex.from_bytes(b"", require_eof=True)
    with pytest.raises(TypeError, match="require_eof"):
        SparseHex.from_bytes(complete, require_eof=1)

    trunc_path = tmp_path / "trunc.hex"
    trunc_path.write_bytes(truncated)
    with pytest.raises(HexFormatError, match="EOF"):
        SparseHex.from_file(trunc_path, require_eof=True)

    ok_path = tmp_path / "ok.hex"
    ok_path.write_bytes(complete)
    assert SparseHex.from_file(ok_path, require_eof=True).get_bytes(0, 1) == b"\x55"


def test_coalesce_gaps_and_immutability():
    empty = SparseHex()
    assert empty.coalesce(16) == []

    sh = SparseHex()
    sh.put_bytes(0x0000, b"\x01\x02")
    sh.put_bytes(0x0006, b"\x03\x04")  # gap = 4
    sh.put_bytes(0x000D, b"\x05\x06")  # gap = 5

    # max_gap=4 merges gap==4, preserves gap==5
    merged = sh.coalesce(max_gap=4, fill=0xFF)
    assert [(s.address, bytes(s.data)) for s in merged] == [
        (0x0000, b"\x01\x02\xff\xff\xff\xff\x03\x04"),
        (0x000D, b"\x05\x06"),
    ]

    # max_gap=0 returns independent copies without merging
    unmerged = sh.coalesce(max_gap=0)
    assert [(s.address, bytes(s.data)) for s in unmerged] == [
        (0x0000, b"\x01\x02"),
        (0x0006, b"\x03\x04"),
        (0x000D, b"\x05\x06"),
    ]
    unmerged[0].data[0] = 0xAA
    assert sh.get_bytes(0x0000, 2) == b"\x01\x02"

    # max_gap=5 merges all three with custom fill
    all_merged = sh.coalesce(max_gap=5, fill=0x00)
    assert [(s.address, bytes(s.data)) for s in all_merged] == [
        (0x0000, b"\x01\x02\x00\x00\x00\x00\x03\x04\x00\x00\x00\x00\x00\x05\x06"),
    ]

    # Validation
    with pytest.raises(ValueError, match="max_gap"):
        sh.coalesce(-1)
    with pytest.raises(TypeError, match="max_gap"):
        sh.coalesce(True)
    with pytest.raises(ValueError, match="fill"):
        sh.coalesce(4, fill=256)
    with pytest.raises(ValueError, match="fill"):
        sh.coalesce(4, fill=-1)
    with pytest.raises(TypeError, match="fill"):
        sh.coalesce(4, fill=False)
