# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import pytest

from sparsehex import HexFormatError, SparseHex


def test_64kb_boundary_crossing_and_ela(backend):
    sh = SparseHex(record_size=16)
    sh.put_bytes(0x0001FFF0, b"A" * 16 + b"B" * 16)

    exported = sh.to_bytes().decode("ascii")
    lines = [line.strip() for line in exported.splitlines() if line.strip()]

    assert lines[0] == ":020000040001F9"
    assert lines[1].startswith(":10FFF000")
    assert lines[2] == ":020000040002F8"
    assert lines[3].startswith(":10000000")

    reloaded = SparseHex.from_bytes(exported.encode("ascii"))
    assert reloaded.get_bytes(0x0001FFF0, 32) == b"A" * 16 + b"B" * 16


def test_32bit_ceiling_and_overflow(backend):
    sh = SparseHex(record_size=16)
    sh.put_bytes(0xFFFFFFE8, b"Z" * 24)
    exported = sh.to_bytes()
    reloaded = SparseHex.from_bytes(exported)
    assert reloaded.get_bytes(0xFFFFFFE8, 24) == b"Z" * 24

    sh_overflow = SparseHex(record_size=16)
    sh_overflow.put_bytes(0xFFFFFFF0, b"Z" * 32)
    with pytest.raises(OverflowError):
        sh_overflow.to_bytes()

    with pytest.raises(HexFormatError, match="32-bit"):
        SparseHex.from_bytes(b":02000004FFFFFC\r\n:02FFFF005A5A4C\r\n:00000001FF\r\n")


def test_checksum_tamper_detection_exhaustive(backend):
    valid_record = ":0300300002337A1E"
    hex_chars = "0123456789ABCDEF"

    lines = [f"{valid_record}\r\n", ":00000001FF\r\n"]
    sh = SparseHex.from_bytes("".join(lines).encode("ascii"))
    assert len(sh) == 3

    prefix = valid_record[0]
    chars = list(valid_record[1:])

    for i in range(len(chars)):
        original_char = chars[i]
        for alt in hex_chars:
            if alt == original_char:
                continue
            chars[i] = alt
            tampered_record = prefix + "".join(chars)
            tampered_data = f"{tampered_record}\r\n:00000001FF\r\n".encode("ascii")

            with pytest.raises(HexFormatError):
                SparseHex.from_bytes(tampered_data)

        chars[i] = original_char


def test_addressing_modes(backend):
    ela_hex = b":020000041234B4\r\n:04000000DEADBEEFC4\r\n:00000001FF\r\n"
    sh_ela = SparseHex.from_bytes(ela_hex)
    assert sh_ela.min_address == 0x12340000
    assert sh_ela.get_bytes(0x12340000, 4) == bytes.fromhex("DEADBEEF")

    esa_hex = b":020000021000EC\r\n:04000000CAFEBABEBC\r\n:00000001FF\r\n"
    sh_esa = SparseHex.from_bytes(esa_hex)
    assert sh_esa.min_address == 0x10000
    assert sh_esa.get_bytes(0x10000, 4) == bytes.fromhex("CAFEBABE")

    esa_high = b":02000002FFFFFE\r\n:01001000AA45\r\n:00000001FF\r\n"
    sh_high = SparseHex.from_bytes(esa_high)
    assert sh_high.extents() == [(0x100000, 0x100001)]
    assert sh_high.get_bytes(0x100000, 1) == b"\xaa"


def test_start_address_records_and_validation(backend):
    sla_hex = b":0400000508000101ED\r\n:0100000055AA\r\n:00000001FF\r\n"
    sh = SparseHex.from_bytes(sla_hex)
    assert sh.start_addr == {"EIP": 0x08000101}
    assert sh.to_bytes() == sla_hex
    assert sh.to_bytes(write_start_addr=False) == b":0100000055AA\r\n:00000001FF\r\n"

    ssa_hex = b":0400000310000200E7\r\n:0100000055AA\r\n:00000001FF\r\n"
    sh_ssa = SparseHex.from_bytes(ssa_hex)
    assert sh_ssa.start_addr == {"CS": 0x1000, "IP": 0x0200}
    assert sh_ssa.to_bytes() == ssa_hex

    for bad_hex in (
        b":020000031000EB\r\n:00000001FF\r\n",
        b":020000050800F1\r\n:00000001FF\r\n",
        b":020001021000EB\r\n:00000001FF\r\n",
        b":0400010310000200E6\r\n:00000001FF\r\n",
        b":020001040800F1\r\n:00000001FF\r\n",
        b":0400010508000101EC\r\n:00000001FF\r\n",
        b":0400000508000101ED\r\n:0400000508000101ED\r\n:00000001FF\r\n",
        b":0400000310000200E7\r\n:0400000508000101ED\r\n:00000001FF\r\n",
    ):
        with pytest.raises(HexFormatError):
            SparseHex.from_bytes(bad_hex)

    sh_bad = SparseHex()
    for invalid_sa in ({"EIP": True}, {"EIP": -1}, {"EIP": 0x1_0000_0000}, {"CS": 0}, {"X": 1}):
        sh_bad.start_addr = invalid_sa
        with pytest.raises(ValueError):
            sh_bad.to_bytes()
