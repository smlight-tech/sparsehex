# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import array
import io
import os
import sys
from pathlib import Path

import intelhex
import pytest

from sparsehex import IntelHex

DATA_DIR = Path(__file__).parent / "data"
SAMPLE_HEX_FILES = [
    DATA_DIR / "synthetic_large_ela.hex",
    DATA_DIR / "synthetic_sparse_pages.hex",
    DATA_DIR / "segmented_realmode.hex",
]


def test_compat_basic_interface(tmp_path):
    ih = IntelHex()
    assert ih.minaddr() is None
    assert ih.maxaddr() is None
    assert len(ih) == 0
    assert ih.tobinarray() == array.array("B")

    ih[0x1000] = 0xAA
    ih[0x1002] = 0xBB
    assert ih.minaddr() == 0x1000
    assert ih.maxaddr() == 0x1002
    assert len(ih) == 2
    assert ih[0x1000] == 0xAA
    assert ih[0x1001] == 0xFF
    assert ih[0x1002] == 0xBB

    arr = ih.tobinarray()
    assert arr == array.array("B", [0xAA, 0xFF, 0xBB])

    arr_sized = ih.tobinarray(start=0x1000, size=2)
    assert arr_sized == array.array("B", [0xAA, 0xFF])

    arr_ended = ih.tobinarray(start=0x1000, end=0x1001)
    assert arr_ended == array.array("B", [0xAA, 0xFF])

    bin_path = tmp_path / "test.bin"
    ih.tobinfile(bin_path)
    assert bin_path.read_bytes() == bytes([0xAA, 0xFF, 0xBB])

    hex_path = tmp_path / "test.hex"
    ih.write_hex_file(hex_path)
    ih_reloaded = IntelHex(hex_path)
    assert ih_reloaded.minaddr() == 0x1000
    assert ih_reloaded.maxaddr() == 0x1002
    assert ih_reloaded.tobinarray() == arr


def test_compat_slice_and_dict():
    ih = IntelHex()
    ih[10] = 1
    ih[11] = 2
    ih[20] = 3

    sub = ih[10:12]
    assert isinstance(sub, IntelHex)
    assert sub[10] == 1
    assert sub[11] == 2
    assert sub.minaddr() == 10
    assert sub.maxaddr() == 11
    assert sub.tobinarray() == array.array("B", [1, 2])
    assert sub.todict() == {10: 1, 11: 2}

    assert ih.segments() == [(10, 12), (20, 21)]
    assert list(ih.addresses()) == [10, 11, 20]
    assert ih.todict() == {10: 1, 11: 2, 20: 3}


@pytest.mark.parametrize("hex_file", SAMPLE_HEX_FILES, ids=lambda p: p.name)
def test_parity_against_legacy_intelhex(backend, hex_file):
    """Verify 100% byte-for-byte binary parity between sparsehex.compat and legacy intelhex."""
    legacy_ih = intelhex.IntelHex(str(hex_file))
    sparse_ih = IntelHex(hex_file)

    assert sparse_ih.minaddr() == legacy_ih.minaddr()
    assert sparse_ih.maxaddr() == legacy_ih.maxaddr()

    legacy_segments = legacy_ih.segments()
    sparse_segments = sparse_ih.segments()
    assert sparse_segments == legacy_segments

    for start, stop in legacy_segments:
        size = stop - start
        legacy_bin = legacy_ih.tobinarray(start=start, size=size)
        sparse_bin = sparse_ih.tobinarray(start=start, size=size)
        assert sparse_bin == legacy_bin

    min_a = legacy_ih.minaddr()
    max_a = legacy_ih.maxaddr()
    check_len = min(65536, max_a - min_a + 1)
    legacy_block = legacy_ih.tobinarray(start=min_a, size=check_len, pad=0xFF)
    sparse_block = sparse_ih.tobinarray(start=min_a, size=check_len, pad=0xFF)
    assert sparse_block == legacy_block


def test_compat_slice_sparse_gap():
    """Verify that slicing across a sparse gap does NOT pad with 0xFF but retains segments."""
    ih = IntelHex()
    ih[0x1000] = 0xAA
    ih[0x20000] = 0xBB

    sub = ih[0x1000:0x20001]
    assert sub.segments() == [(0x1000, 0x1001), (0x20000, 0x20001)]
    assert sub.minaddr() == 0x1000
    assert sub.maxaddr() == 0x20000
    assert sub[0x1000] == 0xAA
    assert sub[0x20000] == 0xBB

    legacy_ih = intelhex.IntelHex()
    legacy_ih[0x1000] = 0xAA
    legacy_ih[0x20000] = 0xBB
    legacy_sub = legacy_ih[0x1000:0x20001]
    assert sub.segments() == legacy_sub.segments()


def _populated_pair():
    legacy = intelhex.IntelHex()
    sparse = IntelHex()
    for addr, val in ((0x100, 0x11), (0x101, 0x22), (0x108, 0x33)):
        legacy[addr] = val
        sparse[addr] = val
    return legacy, sparse


def test_tobinarray_uses_padding_attribute():
    legacy, sparse = _populated_pair()
    legacy.padding = 0x00
    sparse.padding = 0x00
    assert sparse.tobinarray() == legacy.tobinarray()
    assert sparse.tobinarray()[2] == 0x00
    assert sparse.tobinstr(start=0x100, size=4) == legacy.tobinstr(start=0x100, size=4)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"start": 0x100, "size": 4},
        {"end": 0x108, "size": 4},
        {"size": 3},
        {"start": 0x102, "end": 0x108},
        {"start": 0x108, "end": 0x100},
        {"end": 0x104},
        {"start": 0x0FE},
    ],
    ids=lambda kw: ",".join(f"{k}={v:#x}" for k, v in kw.items()),
)
def test_tobinarray_range_resolution_matches_intelhex(kwargs):
    legacy, sparse = _populated_pair()
    assert sparse.tobinarray(**kwargs) == legacy.tobinarray(**kwargs)


def test_tobinarray_rejects_start_end_and_size_together():
    legacy, sparse = _populated_pair()
    with pytest.raises(ValueError):
        legacy.tobinarray(start=0x100, end=0x108, size=4)
    with pytest.raises(ValueError):
        sparse.tobinarray(start=0x100, end=0x108, size=4)


def test_write_hex_file_text_and_binary_streams(tmp_path):
    legacy, sparse = _populated_pair()
    expected_lf = ":020100001122CA\n:0101080033C3\n:00000001FF\n"
    expected_crlf = ":020100001122CA\r\n:0101080033C3\r\n:00000001FF\r\n"

    legacy_text = io.StringIO()
    legacy.write_hex_file(legacy_text)
    text = io.StringIO()
    sparse.write_hex_file(text)
    assert text.getvalue() == expected_lf == legacy_text.getvalue()

    binary = io.BytesIO()
    sparse.write_hex_file(binary)
    assert binary.getvalue() == expected_lf.replace("\n", os.linesep).encode("ascii")

    legacy_crlf = io.StringIO()
    legacy.write_hex_file(legacy_crlf, eolstyle="CRLF")
    text_crlf = io.StringIO()
    sparse.write_hex_file(text_crlf, eolstyle="CRLF")
    assert text_crlf.getvalue() == expected_crlf
    # intelhex emits '\n' on win32 assuming text-file newline translation (even for StringIO)
    assert legacy_crlf.getvalue() == (expected_lf if sys.platform == "win32" else expected_crlf)

    legacy_path_crlf = tmp_path / "legacy_crlf.hex"
    legacy.write_hex_file(str(legacy_path_crlf), eolstyle="CRLF")
    sparse_path_crlf = tmp_path / "sparse_crlf.hex"
    sparse.write_hex_file(sparse_path_crlf, eolstyle="CRLF")
    assert (
        sparse_path_crlf.read_bytes()
        == expected_crlf.encode("ascii")
        == legacy_path_crlf.read_bytes()
    )

    binary_crlf = io.BytesIO()
    sparse.write_hex_file(binary_crlf, eolstyle="CRLF")
    assert binary_crlf.getvalue() == expected_crlf.encode("ascii")

    path_crlf = tmp_path / "crlf.hex"
    sparse.write_hex_file(path_crlf, True, "CRLF", 1)
    assert path_crlf.read_bytes() == (
        b":0101000011ED\r\n:0101010022DB\r\n:0101080033C3\r\n:00000001FF\r\n"
    )
    assert sparse._sparse.record_size == 16

    path_native = tmp_path / "native.hex"
    sparse_sa = IntelHex(sparse)
    sparse_sa.start_addr = {"EIP": 0x08000101}
    sparse_sa.write_hex_file(path_native, False, "native", 4)
    expected_native = expected_lf.replace("\n", os.linesep)
    assert path_native.read_bytes() == expected_native.encode("ascii")

    for bad_eol in ("LF", "CR", "", 16):
        with pytest.raises(ValueError, match="eolstyle"):
            legacy.write_hex_file(io.StringIO(), eolstyle=bad_eol)
        with pytest.raises(ValueError, match="eolstyle"):
            sparse.write_hex_file(io.StringIO(), eolstyle=bad_eol)

    for bad in (True, False, 0, 256):
        with pytest.raises(ValueError, match="byte_count"):
            sparse.write_hex_file(io.StringIO(), byte_count=bad)


def test_positional_args_empty_range_and_zero_size():
    legacy, sparse = _populated_pair()
    assert sparse.tobinarray(0x100, 0x104, 0x55) == legacy.tobinarray(0x100, 0x104, 0x55)
    assert sparse.tobinstr(0x100, 0x104, 0x55) == legacy.tobinstr(0x100, 0x104, 0x55)
    assert sparse.tobinarray(0x100, None, 0x55, 4) == legacy.tobinarray(0x100, None, 0x55, 4)

    empty_legacy = intelhex.IntelHex()
    empty_sparse = IntelHex()
    assert empty_sparse.tobinarray(start=0x10, end=0x13) == empty_legacy.tobinarray(
        start=0x10, end=0x13
    )
    assert empty_sparse.tobinarray(start=0x13, end=0x10) == empty_legacy.tobinarray(
        start=0x13, end=0x10
    )
    assert empty_sparse.tobinstr(0x10, 0x13, 0x00) == b"\x00\x00\x00\x00"

    for bad_size in (0, -1):
        with pytest.raises(ValueError, match="size"):
            sparse.tobinarray(start=0x100, size=bad_size)
        with pytest.raises(ValueError, match="size"):
            empty_sparse.tobinarray(size=bad_size)


def test_negative_index_and_stepped_slices():
    legacy = intelhex.IntelHex()
    sparse = IntelHex()
    for i in range(10):
        legacy[i] = i + 10
        sparse[i] = i + 10
    legacy[0x1000] = 0xAA
    sparse[0x1000] = 0xAA

    with pytest.raises(TypeError):
        _ = sparse[-1]
    with pytest.raises(TypeError):
        sparse[-1] = 0

    for sl in (
        slice(0, 10, 2),
        slice(1, 10, 3),
        slice(None, None, 2),
        slice(8, 2, -2),
        slice(9, 1, -3),
        slice(0, 0x1002, 2),
    ):
        assert sparse[sl].todict() == legacy[sl].todict()

    with pytest.raises(ValueError, match="step"):
        _ = sparse[0:5:0]


def test_gets_puts_start_addr_and_file_methods(tmp_path):
    ih = IntelHex()
    ih.puts(0x200, b"Hello")
    ih.puts(0x205, "!")
    assert ih.gets(0x200, 6) == b"Hello!"
    assert ih.gets(0x200, 0) == b""
    with pytest.raises(KeyError):
        ih.gets(0x200, 8)

    ih.start_addr = {"EIP": 0x08000101}
    copied = IntelHex(ih)
    assert copied.start_addr == {"EIP": 0x08000101}

    hex_with_sa = tmp_path / "with_sa.hex"
    ih.write_hex_file(hex_with_sa, write_start_addr=True)
    reloaded = IntelHex()
    reloaded.fromfile(hex_with_sa, format="hex")
    assert reloaded.start_addr == {"EIP": 0x08000101}
    assert reloaded.gets(0x200, 6) == b"Hello!"

    hex_no_sa = tmp_path / "no_sa.hex"
    ih.write_hex_file(hex_no_sa, write_start_addr=False)
    reloaded_no_sa = IntelHex(hex_no_sa)
    assert reloaded_no_sa.start_addr is None

    out_hex = tmp_path / "tofile.hex"
    ih.tofile(out_hex, format="hex", byte_count=4)
    lines = out_hex.read_text(encoding="ascii").splitlines()
    assert lines[0] == ":0400000508000101ED"
    assert lines[1].startswith(":04020000")

    out_bin = tmp_path / "tofile.bin"
    ih.tofile(out_bin, format="bin")
    assert out_bin.read_bytes() == b"Hello!"

    from_bin = IntelHex()
    from_bin.fromfile(out_bin, format="bin")
    assert from_bin.gets(0, 6) == b"Hello!"

    with pytest.raises(ValueError, match="format"):
        ih.tofile(out_bin, format="srec")
    with pytest.raises(ValueError, match="format"):
        from_bin.fromfile(out_bin, format="srec")


def test_dump_matches_intelhex(capsys):
    legacy = intelhex.IntelHex()
    sparse = IntelHex()
    for obj in (legacy, sparse):
        obj.puts(0x100, b"Hello\x00\x7f\x80World!")
        obj[0x115] = 0x41
        obj.start_addr = {"EIP": 0x08000101}

    for kwargs in ({}, {"width": 8}, {"width": 8, "withpadding": True}):
        leg_buf = io.StringIO()
        sp_buf = io.StringIO()
        legacy.dump(leg_buf, **kwargs)
        sparse.dump(sp_buf, **kwargs)
        assert sp_buf.getvalue() == leg_buf.getvalue()

    sparse.dump()
    captured = capsys.readouterr().out
    leg_buf = io.StringIO()
    legacy.dump(leg_buf)
    assert captured == leg_buf.getvalue()

    cs_legacy = intelhex.IntelHex()
    cs_sparse = IntelHex()
    cs_legacy.start_addr = {"CS": 0x1000, "IP": 0x0200}
    cs_sparse.start_addr = {"CS": 0x1000, "IP": 0x0200}
    leg_cs = io.StringIO()
    sp_cs = io.StringIO()
    cs_legacy.dump(leg_cs)
    cs_sparse.dump(sp_cs)
    assert sp_cs.getvalue() == leg_cs.getvalue()

    with pytest.raises(ValueError, match="width"):
        sparse.dump(io.StringIO(), width=0)


def test_todict_and_fromdict_with_start_addr():
    for start_addr in ({"EIP": 0x08000101}, {"CS": 0x1000, "IP": 0x0200}):
        raw_dict = {0x100: 0xAA, 0x101: 0xBB, 0x200: 0xCC, "start_addr": dict(start_addr)}
        leg = intelhex.IntelHex(raw_dict)
        sp = IntelHex(raw_dict)
        assert sp.todict() == leg.todict()
        assert sp.pydict() == leg.todict()

        reloaded = IntelHex(sp.todict())
        assert reloaded.start_addr == start_addr
        assert reloaded.todict() == leg.todict()

        exported = sp.todict()
        sa_copy = exported["start_addr"]
        assert isinstance(sa_copy, dict)
        sa_copy["EIP" if "EIP" in sa_copy else "CS"] = 0
        assert sp.start_addr == start_addr

        merged = IntelHex({0x100: 0x11, 0x102: 0x22})
        merged.fromdict(raw_dict)
        assert merged.todict() == {
            0x100: 0xAA,
            0x101: 0xBB,
            0x102: 0x22,
            0x200: 0xCC,
            "start_addr": start_addr,
        }

    cleared = IntelHex({0: 0x55, "start_addr": {"EIP": 0x1000}})
    cleared.fromdict({"start_addr": None})
    assert cleared.start_addr is None
    assert cleared.todict() == {0: 0x55}

    guard = IntelHex({0: 0x10})
    guard.start_addr = {"EIP": 0x1234}
    for bad_dict in (
        {2: 0xAA, -1: 0x00},
        {2: 0xAA, True: 0x00},
        {2: 0xAA, "unknown": 0x00},
        {2: True},
        {2: -1},
        {2: 256},
        {2: 0xAA, "start_addr": {"EIP": True}},
        {2: 0xAA, "start_addr": {"BAD": 1}},
    ):
        with pytest.raises(ValueError):
            guard.fromdict(bad_dict)
        with pytest.raises(ValueError):
            IntelHex(bad_dict)
        assert guard.todict() == {0: 0x10, "start_addr": {"EIP": 0x1234}}


def test_delitem_single_and_slices():
    leg = intelhex.IntelHex({i: 0x10 + i for i in range(12)})
    sp = IntelHex({i: 0x10 + i for i in range(12)})

    del leg[3]
    del sp[3]
    assert sp.todict() == leg.todict()

    with pytest.raises(KeyError):
        del sp[3]
    with pytest.raises(KeyError):
        del leg[3]

    for bad_key in (-1, True, False, "0"):
        with pytest.raises(TypeError):
            del sp[bad_key]

    del leg[0:2]
    del sp[0:2]
    assert sp.todict() == leg.todict()

    del leg[4:10:2]
    del sp[4:10:2]
    assert sp.todict() == leg.todict()

    leg2 = intelhex.IntelHex({i: i for i in range(10)})
    sp2 = IntelHex({i: i for i in range(10)})
    del leg2[8:2:-2]
    del sp2[8:2:-2]
    assert sp2.todict() == leg2.todict()

    del leg2[7:1:-1]
    del sp2[7:1:-1]
    assert sp2.todict() == leg2.todict()

    del sp2[:]
    assert sp2.todict() == {}
    del sp2[0:5]

    with pytest.raises(ValueError, match="step"):
        del sp[0:4:0]
    for bad_slice in (slice(False, 2), slice(0, True), slice(0, 2, True)):
        with pytest.raises(TypeError):
            del sp[bad_slice]


def test_slice_assignment_sequences_and_validation():
    leg = intelhex.IntelHex()
    sp = IntelHex()

    leg[0:3] = [1, 2, 3]
    sp[0:3] = [1, 2, 3]
    leg[10:13] = (4, 5, 6)
    sp[10:13] = (4, 5, 6)
    leg[0:6:2] = [0xAA, 0xBB, 0xCC]
    sp[0:6:2] = [0xAA, 0xBB, 0xCC]
    assert sp.todict() == leg.todict()

    sp_open = IntelHex()
    sp_open[:3] = [7, 8, 9]
    sp_open[20:] = [10, 11]
    assert sp_open.todict() == {0: 7, 1: 8, 2: 9, 20: 10, 21: 11}

    sp_buf = IntelHex()
    sp_buf[0x10:0x14] = b"\x01\x02\x03\x04"
    sp_buf[0x20:0x22] = bytearray(b"\x05\x06")
    assert sp_buf.gets(0x10, 4) == b"\x01\x02\x03\x04"
    assert sp_buf.gets(0x20, 2) == b"\x05\x06"

    with pytest.raises(ValueError, match="length"):
        sp[0:3] = [1, 2]
    with pytest.raises(ValueError, match="length"):
        sp[0:6:2] = [1, 2]
    with pytest.raises(TypeError):
        sp[0:3] = "abc"
    with pytest.raises(TypeError):
        sp[:] = [1]
    with pytest.raises(ValueError, match="step"):
        sp[0:3:0] = [1]
    with pytest.raises(ValueError):
        sp[-2:1] = [1, 2, 3]
    for bad_seq in ([True, 1, 2], [-1, 1, 2], [256, 1, 2]):
        with pytest.raises(ValueError):
            sp[0:3] = bad_seq
    for bad_slice in (slice(False, 2), slice(0, True), slice(0, 2, True)):
        with pytest.raises(TypeError):
            sp[bad_slice] = [1, 2]


def test_compat_rejects_bool_as_integer():
    empty = IntelHex()
    pop = IntelHex({0: 0xAA, 1: 0xBB})

    assert (True in pop) is False
    assert (False in pop) is False

    for target in (empty, pop):
        for kwargs in (
            {"start": True},
            {"end": False},
            {"pad": True},
            {"size": True},
            {"size": False},
        ):
            with pytest.raises(TypeError):
                target.tobinarray(**kwargs)

    for bad_slice in (slice(False, 2), slice(0, True), slice(0, 2, True)):
        with pytest.raises(TypeError):
            _ = pop[bad_slice]

    with pytest.raises(TypeError):
        pop.gets(True, 1)
    with pytest.raises(TypeError):
        pop.gets(0, True)
    with pytest.raises(TypeError):
        pop.puts(True, b"a")
    with pytest.raises(TypeError):
        pop.puts(False, b"")
    with pytest.raises(TypeError):
        pop.loadbin(io.BytesIO(b""), offset=True)
