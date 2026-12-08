# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import binascii
import bisect
import enum
from collections.abc import Buffer, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class _FastParseHex(Protocol):
    def __call__(
        self,
        data: bytes | bytearray | memoryview,
        require_eof: bool = ...,
    ) -> tuple[list[tuple[int, bytearray]], dict[str, int] | None]: ...


class _FastFormatHex(Protocol):
    def __call__(
        self,
        segments: list[tuple[int, bytes | bytearray | memoryview]],
        record_size: int = ...,
        eol: bytes | None = ...,
        start_addr: dict[str, int] | None = ...,
    ) -> bytes: ...


fast_format_hex: _FastFormatHex | None
fast_parse_hex: _FastParseHex | None

try:
    from sparsehex._accel import fast_format_hex as _accel_fast_format_hex
    from sparsehex._accel import fast_parse_hex as _accel_fast_parse_hex
except ModuleNotFoundError as err:
    if err.name != "sparsehex._accel":
        raise
    HAS_ACCEL = False
    fast_format_hex = None
    fast_parse_hex = None
else:
    HAS_ACCEL = True
    fast_format_hex = _accel_fast_format_hex
    fast_parse_hex = _accel_fast_parse_hex


class HexFormatError(ValueError):
    """Raised when an Intel HEX file or record is malformed."""


class RecordType(enum.IntEnum):
    DATA = 0x00
    END_OF_FILE = 0x01
    EXTENDED_SEGMENT_ADDRESS = 0x02
    START_SEGMENT_ADDRESS = 0x03
    EXTENDED_LINEAR_ADDRESS = 0x04
    START_LINEAR_ADDRESS = 0x05


@dataclass(slots=True)
class Segment:
    address: int
    data: bytearray

    @property
    def end(self) -> int:
        return self.address + len(self.data)


def _require_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    return value


def _require_optional_int(value: int | None, name: str) -> int | None:
    return None if value is None else _require_int(value, name)


def _validate_uint(value: int, *, upper: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= upper):
        raise ValueError(f"{label} must be an integer in 0..0x{upper:X}")
    return value


def _validate_start_addr(start_addr: dict[str, int]) -> dict[str, int]:
    if not isinstance(start_addr, dict):
        raise TypeError("start_addr must be a dict or None")
    keys = set(start_addr)
    if keys == {"EIP"}:
        eip = _validate_uint(start_addr["EIP"], upper=0xFFFFFFFF, label="start_addr['EIP']")
        return {"EIP": eip}
    if keys == {"CS", "IP"}:
        cs = _validate_uint(start_addr["CS"], upper=0xFFFF, label="start_addr['CS']")
        ip = _validate_uint(start_addr["IP"], upper=0xFFFF, label="start_addr['IP']")
        return {"CS": cs, "IP": ip}
    raise ValueError("start_addr must be {'EIP': u32} or {'CS': u16, 'IP': u16}")


def _as_byte_view(data: Buffer) -> memoryview:
    view = memoryview(data)
    if view.nbytes == 0:
        return memoryview(b"")
    if not view.c_contiguous:
        return memoryview(view.tobytes())
    if view.format == "B" and view.ndim == 1:
        return view
    return view.cast("B")


class SparseHex:
    """In-memory representation of firmware memory segments from Intel HEX."""

    def __init__(self, record_size: int = 16) -> None:
        if (
            isinstance(record_size, bool)
            or not isinstance(record_size, int)
            or not (1 <= record_size <= 255)
        ):
            raise ValueError("record_size must be between 1 and 255")
        self.record_size = record_size
        self.segments: list[Segment] = []
        self.start_addr: dict[str, int] | None = None

    @property
    def min_address(self) -> int:
        if not self.segments:
            raise ValueError("SparseHex is empty")
        return self.segments[0].address

    @property
    def max_address(self) -> int:
        if not self.segments:
            raise ValueError("SparseHex is empty")
        return self.segments[-1].end

    def minaddr(self) -> int:
        """Compatibility helper for legacy intelhex porting."""
        return self.min_address

    def maxaddr(self) -> int:
        """Compatibility helper for legacy intelhex porting."""
        return self.max_address - 1

    def __iter__(self) -> Iterator[Segment]:
        """Iterate over all segments in ascending address order."""
        return iter(self.segments)

    def __len__(self) -> int:
        return sum(len(s.data) for s in self.segments)

    def __contains__(self, address: int) -> bool:
        if isinstance(address, bool) or not isinstance(address, int):
            return False
        if not self.segments:
            return False
        idx = bisect.bisect_right(self.segments, address, key=lambda s: s.address) - 1
        return (
            0 <= idx < len(self.segments)
            and self.segments[idx].address <= address < self.segments[idx].end
        )

    def __repr__(self) -> str:
        exts = self.extents()
        if len(exts) <= 3:
            ext_str = ", ".join(f"0x{s:08X}:0x{e:08X}" for s, e in exts)
        else:
            first = ", ".join(f"0x{s:08X}:0x{e:08X}" for s, e in exts[:2])
            last = f"0x{exts[-1][0]:08X}:0x{exts[-1][1]:08X}"
            ext_str = f"{first}, ... {last}"
        return f"<SparseHex segments={len(self.segments)} mapped_bytes={len(self)} [{ext_str}]>"

    def put_bytes(self, address: int, data: Buffer) -> None:
        """Insert or overlay bytes at address, coalescing contiguous/overlapping segments."""
        _require_int(address, "address")
        if address < 0:
            raise ValueError(f"Address cannot be negative: {address}")
        incoming = _as_byte_view(data)
        if incoming.nbytes == 0:
            return

        write_start = address
        write_end = address + len(incoming)

        if self.segments and self.segments[-1].end == write_start:
            self.segments[-1].data.extend(incoming)
            return

        left = bisect.bisect_left(self.segments, write_start, key=lambda s: s.end)
        right = bisect.bisect_right(self.segments, write_end, key=lambda s: s.address)

        overlapping = self.segments[left:right]

        if not overlapping:
            self.segments.insert(left, Segment(write_start, bytearray(incoming)))
            return

        merged_start = min(write_start, overlapping[0].address)
        merged_end = max(write_end, overlapping[-1].end)
        merged_buf = bytearray(merged_end - merged_start)

        for seg in overlapping:
            seg_rel = seg.address - merged_start
            merged_buf[seg_rel : seg_rel + len(seg.data)] = seg.data

        offset = write_start - merged_start
        merged_buf[offset : offset + len(incoming)] = incoming

        self.segments[left:right] = [Segment(merged_start, merged_buf)]

    def get_bytes(self, address: int, length: int, default: int | None = None) -> bytes | None:
        """Retrieve length bytes iteratively. Returns None if unmapped regions exist and default is None."""
        _require_int(address, "address")
        _require_int(length, "length")
        if default is not None:
            _require_int(default, "default")
            if not (0 <= default <= 255):
                raise ValueError(f"default byte must be between 0 and 255, got {default}")
        if address < 0:
            raise ValueError(f"Address cannot be negative: {address}")
        if length < 0:
            raise ValueError("Length cannot be negative")
        if length == 0:
            return b""

        result = bytearray(length)
        read_end = address + length
        curr_addr = address

        idx = bisect.bisect_right(self.segments, curr_addr, key=lambda s: s.address) - 1
        idx = max(idx, 0)

        while curr_addr < read_end:
            while idx < len(self.segments) and self.segments[idx].end <= curr_addr:
                idx += 1

            seg = self.segments[idx] if idx < len(self.segments) else None

            if seg and seg.address <= curr_addr < seg.end:
                chunk = min(read_end - curr_addr, seg.end - curr_addr)
                seg_offset = curr_addr - seg.address
                dest_offset = curr_addr - address
                result[dest_offset : dest_offset + chunk] = seg.data[
                    seg_offset : seg_offset + chunk
                ]
                curr_addr += chunk
            else:
                if default is None:
                    return None

                next_addr = seg.address if (seg and seg.address > curr_addr) else read_end
                gap_len = min(read_end - curr_addr, next_addr - curr_addr)
                dest_offset = curr_addr - address
                result[dest_offset : dest_offset + gap_len] = bytes([default]) * gap_len
                curr_addr += gap_len

        return bytes(result)

    def has_data(self, address: int, length: int) -> bool:
        """Return True if any bytes within [address, address + length) are mapped."""
        _require_int(address, "address")
        _require_int(length, "length")
        if address < 0:
            raise ValueError(f"Address cannot be negative: {address}")
        if length <= 0:
            return False
        read_end = address + length
        left = bisect.bisect_right(self.segments, address, key=lambda s: s.end)
        return left < len(self.segments) and self.segments[left].address < read_end

    def get_region(self, address: int, length: int, fill: int | None = 0xFF) -> bytes | None:
        """Retrieve a contiguous memory region of length bytes with unmapped gaps padded by fill.

        Returns None if no data is mapped within the requested address range, or if fill is None
        and unmapped gaps exist.
        """
        _require_int(address, "address")
        _require_int(length, "length")
        if fill is not None:
            _require_int(fill, "fill")
            if not (0 <= fill <= 255):
                raise ValueError(f"fill byte must be between 0 and 255, got {fill}")
        if address < 0:
            raise ValueError(f"Address cannot be negative: {address}")
        if length < 0:
            raise ValueError("Length cannot be negative")
        if length == 0:
            return b""
        if not self.has_data(address, length):
            return None
        return self.get_bytes(address, length, default=fill)

    def delete_region(self, address: int, length: int) -> None:
        """Unmap all bytes within [address, address + length)."""
        _require_int(address, "address")
        _require_int(length, "length")
        if address < 0:
            raise ValueError(f"Address cannot be negative: {address}")
        if length <= 0:
            return
        del_start = address
        del_end = address + length

        left = bisect.bisect_right(self.segments, del_start, key=lambda s: s.end)
        right = bisect.bisect_left(self.segments, del_end, key=lambda s: s.address)

        overlapping = self.segments[left:right]
        if not overlapping:
            return

        replacements = []
        first = overlapping[0]
        if first.address < del_start:
            replacements.append(
                Segment(first.address, bytearray(first.data[: del_start - first.address]))
            )

        last = overlapping[-1]
        if last.end > del_end:
            replacements.append(Segment(del_end, bytearray(last.data[del_end - last.address :])))

        self.segments[left:right] = replacements

    def __getitem__(self, key: int | slice) -> int | bytes:
        if isinstance(key, int) and not isinstance(key, bool):
            if key < 0:
                raise ValueError("Negative addresses are not supported in SparseHex")
            data = self.get_bytes(key, 1)
            if data is None:
                raise KeyError(f"Address 0x{key:X} is not populated")
            return data[0]
        elif isinstance(key, slice):
            start = _require_optional_int(key.start, "slice start")
            stop = _require_optional_int(key.stop, "slice stop")
            step = _require_optional_int(key.step, "slice step")
            if (start is not None and start < 0) or (stop is not None and stop < 0):
                raise ValueError("Negative slice addresses are not supported in SparseHex")
            if step not in (None, 1):
                raise ValueError("Slice step is not supported in SparseHex")
            if start is None:
                raise ValueError("Slice start address required for SparseHex")
            if stop is None:
                raise ValueError("Slice stop address required for SparseHex")
            if stop <= start:
                return b""
            length = stop - start
            data = self.get_bytes(start, length)
            if data is None:
                raise KeyError(f"Address range 0x{start:X}:0x{stop:X} contains unmapped space")
            return data
        else:
            raise TypeError(f"Invalid key type: {type(key)}")

    def __setitem__(self, key: int | slice, value: int | Buffer) -> None:
        if isinstance(key, int) and not isinstance(key, bool):
            if key < 0:
                raise ValueError("Negative addresses are not supported in SparseHex")
            if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 255):
                raise ValueError("Single byte integer (0-255) required for int indexing")
            self.put_bytes(key, bytes([value]))
        elif isinstance(key, slice):
            start = _require_optional_int(key.start, "slice start")
            stop = _require_optional_int(key.stop, "slice stop")
            step = _require_optional_int(key.step, "slice step")
            if (start is not None and start < 0) or (stop is not None and stop < 0):
                raise ValueError("Negative slice addresses are not supported in SparseHex")
            if step not in (None, 1):
                raise ValueError("Slice step is not supported in SparseHex")
            if start is None:
                raise ValueError("Slice start address required for SparseHex assignment")
            if not isinstance(value, Buffer):
                raise TypeError("Buffer required for slice assignment")
            view = _as_byte_view(value)
            if stop is not None and (stop - start) != len(view):
                raise ValueError("Slice length must match buffer size")
            self.put_bytes(start, view)
        else:
            raise TypeError(f"Invalid key type: {type(key)}")

    def items(self) -> Iterator[tuple[int, int]]:
        """Yield (address, byte_value) for every populated byte in the image."""
        for seg in self.segments:
            for offset, val in enumerate(seg.data):
                yield seg.address + offset, val

    def extents(self) -> list[tuple[int, int]]:
        return [(seg.address, seg.end) for seg in self.segments]

    def coalesce(self, max_gap: int, fill: int = 0xFF) -> list[Segment]:
        """Return new segments with gaps of at most ``max_gap`` bytes bridged by ``fill``.

        Does not mutate ``self.segments``.
        """
        _require_int(max_gap, "max_gap")
        if max_gap < 0:
            raise ValueError(f"max_gap cannot be negative: {max_gap}")
        _require_int(fill, "fill")
        if not (0 <= fill <= 255):
            raise ValueError(f"fill byte must be between 0 and 255, got {fill}")
        if not self.segments:
            return []

        merged: list[Segment] = [
            Segment(self.segments[0].address, bytearray(self.segments[0].data))
        ]
        for seg in self.segments[1:]:
            gap = seg.address - merged[-1].end
            if gap <= max_gap:
                if gap > 0:
                    merged[-1].data.extend(bytes([fill]) * gap)
                merged[-1].data.extend(seg.data)
            else:
                merged.append(Segment(seg.address, bytearray(seg.data)))
        return merged

    @classmethod
    def from_bytes(
        cls,
        content: Buffer | str,
        record_size: int = 16,
        require_eof: bool = False,
    ) -> SparseHex:
        """Parse Intel HEX bytes or ASCII text into a SparseHex image.

        Addressing uses linear addition matching ``intelhex`` and GNU ``objcopy``:
        ``0x02`` (ESA) sets ``base = value << 4``, ``0x04`` (ELA) sets ``base = value << 16``,
        and data records write byte ``i`` at ``base + offset + i`` across 64 KiB and 1 MiB
        boundaries without wraparound. Any data record exceeding ``0xFFFFFFFF`` is rejected.

        When ``require_eof`` is True, raises :class:`HexFormatError` if the input does not
        contain an Intel HEX End-of-File (``0x01``) record.
        """
        if not isinstance(require_eof, bool):
            raise TypeError(f"require_eof must be a bool, not {type(require_eof).__name__}")
        instance = cls(record_size=record_size)
        raw: bytes | bytearray

        if isinstance(content, str):
            try:
                raw = content.encode("ascii")
            except UnicodeEncodeError as err:
                raise HexFormatError(f"Non-ASCII character in Intel HEX input: {err}") from err
        elif isinstance(content, (bytes, bytearray)):
            raw = content
        else:
            raw = bytes(content)

        if HAS_ACCEL and fast_parse_hex is not None:
            try:
                segments, start_addr = fast_parse_hex(raw, require_eof=require_eof)
            except ValueError as err:
                raise HexFormatError(str(err)) from err
            instance.segments = [Segment(addr, data) for addr, data in segments]
            instance.start_addr = start_addr
            return instance

        base_address = 0
        saw_eof = False
        raw_bytes = raw if isinstance(raw, bytes) else bytes(raw)

        for line_no, raw_line in enumerate(raw_bytes.split(b"\n"), start=1):
            line = raw_line.removesuffix(b"\r").strip(b" \t")
            if not line:
                continue

            if line[:1] != b":":
                raise HexFormatError(f"Line {line_no}: Missing ':' prefix")

            try:
                line_bytes = binascii.unhexlify(line[1:])
            except binascii.Error as err:
                raise HexFormatError(f"Line {line_no}: Malformed hex: {err}") from err

            if len(line_bytes) < 5:
                raise HexFormatError(f"Line {line_no}: Record truncated")

            byte_count = line_bytes[0]
            if len(line_bytes) != byte_count + 5:
                raise HexFormatError(
                    f"Line {line_no}: Length mismatch: "
                    f"expected {byte_count + 5}, got {len(line_bytes)}"
                )

            if sum(line_bytes) & 0xFF != 0:
                raise HexFormatError(f"Line {line_no}: Checksum mismatch")

            addr_offset = (line_bytes[1] << 8) | line_bytes[2]
            rec_type = line_bytes[3]
            data = line_bytes[4 : 4 + byte_count]

            if rec_type == RecordType.DATA:
                if not data:
                    continue
                phys_addr = base_address + addr_offset
                if phys_addr + len(data) > 0x1_0000_0000:
                    raise HexFormatError(
                        f"Line {line_no}: Data record exceeds 32-bit address space"
                    )
                instance.put_bytes(phys_addr, data)
            elif rec_type in (
                RecordType.EXTENDED_LINEAR_ADDRESS,
                RecordType.EXTENDED_SEGMENT_ADDRESS,
            ):
                if addr_offset != 0:
                    raise HexFormatError(
                        f"Line {line_no}: Type {rec_type:02X} record must have load offset 0000"
                    )
                if len(data) != 2:
                    raise HexFormatError(
                        f"Line {line_no}: Type {rec_type:02X} record must have length 2, "
                        f"got {len(data)}"
                    )
                if rec_type == RecordType.EXTENDED_LINEAR_ADDRESS:
                    base_address = int.from_bytes(data, "big") << 16
                else:
                    base_address = int.from_bytes(data, "big") << 4
            elif rec_type == RecordType.END_OF_FILE:
                # Intel HEX EOF offsets are tolerated for compatibility with legacy toolchains.
                if len(data) != 0:
                    raise HexFormatError(
                        f"Line {line_no}: EOF record must have length 0, got {len(data)}"
                    )
                saw_eof = True
                break
            elif rec_type == RecordType.START_SEGMENT_ADDRESS:
                if addr_offset != 0:
                    raise HexFormatError(
                        f"Line {line_no}: Type 03 record must have load offset 0000"
                    )
                if len(data) != 4:
                    raise HexFormatError(
                        f"Line {line_no}: Type 03 record must have length 4, got {len(data)}"
                    )
                if instance.start_addr is not None:
                    raise HexFormatError(f"Line {line_no}: Duplicate start address record")
                instance.start_addr = {
                    "CS": int.from_bytes(data[0:2], "big"),
                    "IP": int.from_bytes(data[2:4], "big"),
                }
            elif rec_type == RecordType.START_LINEAR_ADDRESS:
                if addr_offset != 0:
                    raise HexFormatError(
                        f"Line {line_no}: Type 05 record must have load offset 0000"
                    )
                if len(data) != 4:
                    raise HexFormatError(
                        f"Line {line_no}: Type 05 record must have length 4, got {len(data)}"
                    )
                if instance.start_addr is not None:
                    raise HexFormatError(f"Line {line_no}: Duplicate start address record")
                instance.start_addr = {"EIP": int.from_bytes(data, "big")}
            else:
                raise HexFormatError(f"Line {line_no}: Unknown record type 0x{rec_type:02X}")

        if require_eof and not saw_eof:
            raise HexFormatError("missing EOF record (:00000001FF)")

        return instance

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        record_size: int = 16,
        require_eof: bool = False,
    ) -> SparseHex:
        return cls.from_bytes(
            Path(path).read_bytes(),
            record_size=record_size,
            require_eof=require_eof,
        )

    def to_bytes(
        self,
        line_ending: str = "\r\n",
        write_start_addr: bool = True,
        record_size: int | None = None,
    ) -> bytes:
        size = self.record_size if record_size is None else record_size
        if isinstance(size, bool) or not isinstance(size, int) or not (1 <= size <= 255):
            raise ValueError(f"record_size must be between 1 and 255, got {size}")
        eol = line_ending.encode("ascii")
        start_addr = (
            _validate_start_addr(self.start_addr)
            if write_start_addr and self.start_addr is not None
            else None
        )
        if HAS_ACCEL and fast_format_hex is not None:
            return fast_format_hex(
                [(s.address, s.data) for s in self.segments],
                record_size=size,
                eol=eol,
                start_addr=start_addr,
            )

        out = bytearray()
        if start_addr is not None:
            if "EIP" in start_addr:
                eip = start_addr["EIP"]
                record = bytes([0x04, 0x00, 0x00, RecordType.START_LINEAR_ADDRESS]) + eip.to_bytes(
                    4, "big"
                )
            else:
                cs = start_addr["CS"]
                ip = start_addr["IP"]
                record = (
                    bytes([0x04, 0x00, 0x00, RecordType.START_SEGMENT_ADDRESS])
                    + cs.to_bytes(2, "big")
                    + ip.to_bytes(2, "big")
                )
            chk = (-sum(record)) & 0xFF
            out.extend(b":")
            out.extend(binascii.hexlify(record).upper())
            out.extend(binascii.hexlify(bytes([chk])).upper())
            out.extend(eol)

        current_ela = 0

        for seg in self.segments:
            offset = 0
            total_len = len(seg.data)

            while offset < total_len:
                abs_addr = seg.address + offset
                if abs_addr > 0xFFFFFFFF:
                    raise OverflowError(
                        f"Address 0x{abs_addr:X} exceeds 32-bit limit for Intel HEX"
                    )

                required_ela = abs_addr >> 16

                if required_ela != current_ela:
                    ela_bytes = required_ela.to_bytes(2, "big")
                    record = (
                        bytes([0x02, 0x00, 0x00, RecordType.EXTENDED_LINEAR_ADDRESS]) + ela_bytes
                    )
                    chk = (-sum(record)) & 0xFF
                    out.extend(b":")
                    out.extend(binascii.hexlify(record).upper())
                    out.extend(binascii.hexlify(bytes([chk])).upper())
                    out.extend(eol)
                    current_ela = required_ela

                page_boundary = ((abs_addr >> 16) + 1) << 16
                max_in_page = min(size, page_boundary - abs_addr)
                chunk_len = min(max_in_page, total_len - offset)
                chunk = seg.data[offset : offset + chunk_len]

                record_addr = abs_addr & 0xFFFF
                record = (
                    bytes(
                        [
                            chunk_len,
                            (record_addr >> 8) & 0xFF,
                            record_addr & 0xFF,
                            RecordType.DATA,
                        ]
                    )
                    + chunk
                )
                chk = (-sum(record)) & 0xFF
                out.extend(b":")
                out.extend(binascii.hexlify(record).upper())
                out.extend(binascii.hexlify(bytes([chk])).upper())
                out.extend(eol)

                offset += chunk_len

        out.extend(b":00000001FF")
        out.extend(eol)
        return bytes(out)

    def write_file(
        self,
        path: str | Path,
        line_ending: str = "\r\n",
        write_start_addr: bool = True,
        record_size: int | None = None,
    ) -> None:
        Path(path).write_bytes(
            self.to_bytes(
                line_ending=line_ending,
                write_start_addr=write_start_addr,
                record_size=record_size,
            )
        )
