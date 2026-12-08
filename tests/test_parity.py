# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import shutil
import subprocess
from pathlib import Path

import intelhex
import pytest

from sparsehex import SparseHex, core
from sparsehex.compat import IntelHex as FastIntelHex

DATA_DIR = Path(__file__).parent / "data"
TEST_HEX_FILES = [
    DATA_DIR / "synthetic_large_ela.hex",
    DATA_DIR / "synthetic_sparse_pages.hex",
    DATA_DIR / "segmented_realmode.hex",
]


@pytest.mark.parametrize("hex_path", TEST_HEX_FILES, ids=lambda p: p.name)
def test_binary_parity_with_legacy_intelhex(backend, hex_path, tmp_path):
    legacy = intelhex.IntelHex(str(hex_path))
    fast = FastIntelHex(hex_path)

    assert legacy.minaddr() == fast.minaddr()
    assert legacy.maxaddr() == fast.maxaddr()
    assert sorted(legacy.segments()) == sorted(fast.segments())

    legacy_bin = legacy.tobinarray()
    assert fast.tobinarray() == legacy_bin

    tmp_out = tmp_path / f"reexported_{hex_path.name}"
    fast.write_hex_file(tmp_out)
    assert intelhex.IntelHex(str(tmp_out)).tobinarray() == legacy_bin


@pytest.mark.parametrize("hex_path", TEST_HEX_FILES, ids=lambda p: p.name)
def test_gnu_objcopy_interoperability(hex_path, tmp_path):
    """Verify byte-for-byte binary parity between sparsehex export and GNU objcopy."""
    objcopy_bin = shutil.which("objcopy")
    if not objcopy_bin:
        pytest.skip("GNU objcopy not installed on system")

    expected_bin = tmp_path / "expected_objcopy.bin"
    subprocess.run(
        [objcopy_bin, "-I", "ihex", "-O", "binary", str(hex_path), str(expected_bin)],
        check=True,
    )

    actual_bin = tmp_path / "actual_sparsehex.bin"
    FastIntelHex(hex_path).tobinfile(actual_bin, pad=0x00)
    assert expected_bin.read_bytes() == actual_bin.read_bytes()


def _outcome(monkeypatch, accel_enabled, fn):
    monkeypatch.setattr(core, "HAS_ACCEL", accel_enabled)
    try:
        return "ok", fn()
    except (ValueError, OverflowError) as err:
        return "error", type(err)


REC = b":10010000214601360121470136003E030040000030"
EOF_REC = b":00000001FF"

PARSE_CASES = {
    "crlf": REC + b"\r\n" + EOF_REC + b"\r\n",
    "lf": REC + b"\n" + EOF_REC + b"\n",
    "cr_only_rejected": REC + b"\r" + EOF_REC + b"\r",
    "space_tab_trimmed": b" \t" + REC + b" \t\r\n" + EOF_REC,
    "embedded_space_rejected": b":10 010000214601360121470136003E030040000030\n" + EOF_REC,
    "formfeed_line_rejected": REC + b"\n\x0c\n" + EOF_REC,
    "vertical_tab_rejected": REC + b"\x0b\n" + EOF_REC,
    "non_ascii_rejected": b":10\xff0100\n",
    "lowercase_hex": REC.lower() + b"\n" + EOF_REC,
    "start_linear": b":0400000508000000EF\n" + EOF_REC,
    "start_segment": b":0400000300001000E9\n" + EOF_REC,
    "start_linear_bad_len_rejected": b":020000050800F1\n" + EOF_REC,
    "start_segment_bad_len_rejected": b":020000031000EB\n" + EOF_REC,
    "start_linear_nonzero_offset_rejected": b":0400010508000000EE\n" + EOF_REC,
    "start_segment_nonzero_offset_rejected": b":0400010300001000E8\n" + EOF_REC,
    "ela_nonzero_offset_rejected": b":020001040800F1\n" + EOF_REC,
    "esa_nonzero_offset_rejected": b":020001021000EB\n" + EOF_REC,
    "duplicate_start_addr_rejected": b":0400000508000000EF\n:0400000300001000E9\n" + EOF_REC,
    "unknown_type_rejected": b":00000006FA\n" + EOF_REC,
    "ela_bad_length_rejected": b":0100000400FB\n" + EOF_REC,
    "eof_with_data_rejected": b":01000001AA54\n",
    "data_after_eof_ignored": EOF_REC + b"\n" + REC,
    "garbage_after_eof_ignored": EOF_REC + b"\nnot hex",
    "missing_eof": REC + b"\n",
    "empty_data_record": b":0001000000FF\n" + EOF_REC,
    "esa_linear_past_1mib": b":02000002FFFFFE\n:01001000AA45\n" + EOF_REC,
    "data_overflow_past_32bit_rejected": b":02000004FFFFFC\n:02FFFF005A5A4C\n" + EOF_REC,
    "oversized_record_rejected": b":" + b"00" * 261 + b"\n" + EOF_REC,
    "overlap_later_wins": b":040000001122334452\n:01000100FFFF\n" + EOF_REC,
}


@pytest.mark.parametrize("raw", PARSE_CASES.values(), ids=PARSE_CASES.keys())
def test_parse_backend_parity(accel, monkeypatch, raw):
    def parse():
        sh = SparseHex.from_bytes(raw)
        return [(s.address, bytes(s.data)) for s in sh.segments], sh.start_addr

    assert _outcome(monkeypatch, True, parse) == _outcome(monkeypatch, False, parse)


FORMAT_CASES = {
    "page0_no_ela": ([(0x0000, b"\x01\x02")], None),
    "page1_ela": ([(0x10000, b"\x01")], None),
    "empty": ([], None),
    "crosses_64k": ([(0xFFF8, bytes(range(32)))], None),
    "top_32bit_window": ([(0xFFFFFFE0, bytes(range(32)))], {"EIP": 0xFFFFFFE0}),
    "ends_at_4gib": ([(0xFFFFFFF0, b"Z" * 16)], None),
    "past_4gib": ([(0xFFFFFFF0, b"Z" * 17)], None),
    "starts_past_4gib": ([(0x100000000, b"Z")], None),
    "multi_segment_sla": (
        [(0x0800_0000, b"\xaa" * 40), (0x0801_0000, b"\xbb" * 3)],
        {"EIP": 0x0800_0001},
    ),
    "multi_segment_ssa": ([(0x10000, b"\xcc" * 8)], {"CS": 0x1000, "IP": 0x0200}),
    "invalid_start_addr": ([(0x0000, b"\x01")], {"EIP": True}),
}


@pytest.mark.parametrize("record_size", [1, 16, 255])
@pytest.mark.parametrize("case", FORMAT_CASES.values(), ids=FORMAT_CASES.keys())
def test_format_backend_parity(accel, monkeypatch, case, record_size):
    chunks, start_addr = case
    sh = SparseHex(record_size=record_size)
    sh.start_addr = start_addr
    for addr, data in chunks:
        sh.put_bytes(addr, data)

    def fmt():
        return sh.to_bytes(line_ending="\n")

    assert _outcome(monkeypatch, True, fmt) == _outcome(monkeypatch, False, fmt)


@pytest.mark.parametrize("hex_path", TEST_HEX_FILES, ids=lambda p: p.name)
def test_firmware_backend_parity(accel, monkeypatch, hex_path):
    raw = hex_path.read_bytes()

    def round_trip():
        sh = SparseHex.from_bytes(raw)
        return sh.segments, sh.to_bytes()

    rust = _outcome(monkeypatch, True, round_trip)
    assert rust[0] == "ok"
    assert rust == _outcome(monkeypatch, False, round_trip)
