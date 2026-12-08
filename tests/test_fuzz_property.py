# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sparsehex import HexFormatError, SparseHex, core

low_mem_op = st.tuples(
    st.integers(min_value=0, max_value=0x000F_FFFF),
    st.binary(min_size=1, max_size=128),
)
high_mem_op = st.integers(min_value=0xFFFF_FFE0, max_value=0xFFFF_FFFF).flatmap(
    lambda addr: st.tuples(
        st.just(addr),
        st.binary(min_size=1, max_size=0x1_0000_0000 - addr),
    )
)
mem_op = st.one_of(low_mem_op, high_mem_op)

start_addr_st = st.one_of(
    st.none(),
    st.builds(lambda eip: {"EIP": eip}, st.integers(min_value=0, max_value=0xFFFF_FFFF)),
    st.builds(
        lambda cs, ip: {"CS": cs, "IP": ip},
        st.integers(min_value=0, max_value=0xFFFF),
        st.integers(min_value=0, max_value=0xFFFF),
    ),
)


@given(st.lists(mem_op, min_size=1, max_size=30), start_addr_st)
@settings(max_examples=50, deadline=None)
def test_fuzz_interval_properties(ops, start_addr):
    hex_map = SparseHex()
    hex_map.start_addr = start_addr
    model = {}

    for addr, data in ops:
        hex_map.put_bytes(addr, data)
        for i, b in enumerate(data):
            model[addr + i] = b

    assert len(hex_map) == len(model)

    for addr, val in model.items():
        assert hex_map[addr] == val

    extents = hex_map.extents()
    for i in range(len(extents) - 1):
        curr_start, curr_end = extents[i]
        next_start, _ = extents[i + 1]
        assert curr_start < curr_end
        assert curr_end < next_start

    serialized = hex_map.to_bytes()
    reloaded = SparseHex.from_bytes(serialized)
    assert len(reloaded) == len(hex_map)
    assert reloaded.start_addr == start_addr
    for addr, val in model.items():
        assert reloaded[addr] == val


def _parse_outcome(raw):
    try:
        sh = SparseHex.from_bytes(raw)
        return [(s.address, bytes(s.data)) for s in sh.segments], sh.start_addr
    except HexFormatError:
        return HexFormatError


@given(
    st.lists(mem_op, min_size=1, max_size=30),
    st.integers(min_value=1, max_value=255),
    start_addr_st,
)
@settings(max_examples=50, deadline=None)
def test_fuzz_backend_format_parity(accel, ops, record_size, start_addr):
    hex_map = SparseHex(record_size=record_size)
    hex_map.start_addr = start_addr
    for addr, data in ops:
        hex_map.put_bytes(addr, data)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(core, "HAS_ACCEL", True)
        rust_text = hex_map.to_bytes()
        rust_parsed = _parse_outcome(rust_text)
        mp.setattr(core, "HAS_ACCEL", False)
        assert hex_map.to_bytes() == rust_text
        assert _parse_outcome(rust_text) == rust_parsed


HEXISH_ALPHABET = b":0123456789ABCDEFabcdef \t\r\n\x0b"
hexish = st.binary(max_size=200).map(
    lambda b: bytes(HEXISH_ALPHABET[x % len(HEXISH_ALPHABET)] for x in b)
)


@given(st.lists(st.one_of(hexish, st.sampled_from([b":00000001FF", b":0100000055AA"]))))
@settings(max_examples=300, deadline=None)
def test_fuzz_backend_parse_parity(accel, chunks):
    raw = b"\n".join(chunks)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(core, "HAS_ACCEL", True)
        rust = _parse_outcome(raw)
        mp.setattr(core, "HAS_ACCEL", False)
        assert _parse_outcome(raw) == rust
