# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

from types import ModuleType

import pytest

from sparsehex import HexFormatError, SparseHex

SPEC_RECORD = b":10010000214601360121470136003E030040000030"
SPEC_PAYLOAD = bytes.fromhex("214601360121470136003E0300400000")


def test_checksum_record_vector(backend):
    sh = SparseHex.from_bytes(b":0300300002337A1E\r\n:00000001FF\r\n")
    assert sh.extents() == [(0x0030, 0x0033)]
    assert sh.get_bytes(0x0030, 3) == b"\x02\x33\x7a"
    with pytest.raises(HexFormatError):
        SparseHex.from_bytes(b":0300300002337A1F\r\n:00000001FF\r\n")


def test_spec_data_record(backend):
    sh = SparseHex.from_bytes(SPEC_RECORD + b"\r\n:00000001FF\r\n")
    assert sh.extents() == [(0x0100, 0x0110)]
    assert sh.get_bytes(0x0100, 16) == SPEC_PAYLOAD


def test_format_pure_python_vs_rust(backend):
    sh = SparseHex(record_size=16)
    sh.put_bytes(0x1000, b"0123456789ABCDEF0123456789ABCDEF")
    exported = sh.to_bytes()
    assert exported == (
        b":10100000303132333435363738394142434445463E\r\n"
        b":10101000303132333435363738394142434445462E\r\n"
        b":00000001FF\r\n"
    )
    sh_reloaded = SparseHex.from_bytes(exported)
    assert sh_reloaded.get_bytes(0x1000, 32) == b"0123456789ABCDEF0123456789ABCDEF"


def test_fast_parse_hex(accel: ModuleType):
    hex_data = b":020000040800F2\r\n" + SPEC_RECORD + b"\r\n:00000001FF\r\n"
    segments, start_addr = accel.fast_parse_hex(hex_data)
    assert start_addr is None
    assert len(segments) == 1
    addr, data = segments[0]
    assert addr == 0x08000100
    assert isinstance(data, bytearray)
    assert bytes(data) == SPEC_PAYLOAD


@pytest.mark.parametrize("wrap", [bytes, bytearray, memoryview], ids=lambda t: t.__name__)
def test_fast_parse_hex_buffer_types(accel: ModuleType, wrap):
    hex_data = wrap(SPEC_RECORD + b"\n:00000001FF\n")
    assert accel.fast_parse_hex(hex_data) == ([(0x0100, bytearray(SPEC_PAYLOAD))], None)


def test_fast_parse_and_format_start_addresses(accel: ModuleType):
    sla = b":0400000508000101ED\r\n" + SPEC_RECORD + b"\r\n:00000001FF\r\n"
    segments, start_addr = accel.fast_parse_hex(sla)
    assert start_addr == {"EIP": 0x08000101}
    assert (
        accel.fast_format_hex(segments, record_size=16, eol=b"\r\n", start_addr=start_addr) == sla
    )

    ssa = b":0400000310000200E7\r\n" + SPEC_RECORD + b"\r\n:00000001FF\r\n"
    segments_s, start_addr_s = accel.fast_parse_hex(ssa)
    assert start_addr_s == {"CS": 0x1000, "IP": 0x0200}
    assert (
        accel.fast_format_hex(segments_s, record_size=16, eol=b"\r\n", start_addr=start_addr_s)
        == ssa
    )


def test_fast_parse_hex_rejects_str(accel: ModuleType):
    with pytest.raises(TypeError):
        accel.fast_parse_hex(":00000001FF")


def test_fast_format_hex(accel: ModuleType):
    segments = [(0x08000100, SPEC_PAYLOAD)]
    formatted = accel.fast_format_hex(segments, record_size=16, eol=b"\r\n")
    assert formatted == (b":020000040800F2\r\n" + SPEC_RECORD + b"\r\n:00000001FF\r\n")


@pytest.mark.parametrize("record_size", [0, 256])
def test_fast_format_hex_rejects_record_size(accel: ModuleType, record_size):
    with pytest.raises(ValueError, match="record_size must be between 1 and 255"):
        accel.fast_format_hex([(0, b"\x00")], record_size=record_size)


def test_fast_format_hex_rejects_address_overflow(accel: ModuleType):
    with pytest.raises(OverflowError, match="0x100000000"):
        accel.fast_format_hex([(0xFFFFFFFF, b"\x00\x00")])
