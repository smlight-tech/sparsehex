# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

def fast_parse_hex(
    data: bytes | bytearray | memoryview,
    require_eof: bool = ...,
) -> tuple[list[tuple[int, bytearray]], dict[str, int] | None]: ...
def fast_format_hex(
    segments: list[tuple[int, bytes | bytearray | memoryview]],
    record_size: int = ...,
    eol: bytes | None = ...,
    start_addr: dict[str, int] | None = ...,
) -> bytes: ...
