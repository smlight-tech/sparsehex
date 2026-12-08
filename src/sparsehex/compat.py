# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import array
import io
import os
import sys
from collections.abc import Buffer, Iterator, Sequence
from pathlib import Path
from typing import Any

from sparsehex.core import (
    Segment,
    SparseHex,
    _as_byte_view,
    _require_optional_int,
    _validate_start_addr,
)


class NotEnoughDataError(KeyError):
    """Raised by IntelHex.gets() when the requested range contains unmapped bytes."""


class IntelHex:
    """Drop-in compatibility facade for legacy intelhex.IntelHex."""

    def __init__(self, source: Any = None) -> None:
        self.padding: int = 0xFF
        self._sparse = SparseHex()

        if source is not None:
            if isinstance(source, IntelHex):
                self._sparse.segments = [
                    Segment(s.address, bytearray(s.data)) for s in source._sparse.segments
                ]
                self._sparse.start_addr = (
                    dict(source.start_addr) if source.start_addr is not None else None
                )
                self.padding = source.padding
            elif isinstance(source, SparseHex):
                self._sparse.segments = [
                    Segment(s.address, bytearray(s.data)) for s in source.segments
                ]
                self._sparse.start_addr = (
                    dict(source.start_addr) if source.start_addr is not None else None
                )
            elif isinstance(source, dict):
                self.fromdict(source)
            elif isinstance(source, (str, Path)):
                self.loadfile(source)
            elif hasattr(source, "read"):
                self.readfile(source)
            else:
                raise TypeError(f"Unsupported source type: {type(source)}")

    @property
    def start_addr(self) -> dict[str, int] | None:
        return self._sparse.start_addr

    @start_addr.setter
    def start_addr(self, value: dict[str, int] | None) -> None:
        self._sparse.start_addr = value

    def fromdict(self, dikt: dict[Any, Any]) -> None:
        """Load addresses and optional ``start_addr`` from a dictionary."""
        if not isinstance(dikt, dict):
            raise TypeError(f"Expected dict, got {type(dikt).__name__}")

        has_start_addr = "start_addr" in dikt
        parsed_sa: dict[str, int] | None = None
        if has_start_addr and dikt["start_addr"] is not None:
            parsed_sa = _validate_start_addr(dikt["start_addr"])

        entries: list[tuple[int, int]] = []
        for k, v in dikt.items():
            if k == "start_addr":
                continue
            if isinstance(k, bool) or not isinstance(k, int) or k < 0:
                raise ValueError("Source dictionary should have only non-negative int keys")
            if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 255):
                raise ValueError(f"Byte value at address 0x{k:X} must be integer in 0..255")
            entries.append((k, v))

        entries.sort(key=lambda item: item[0])
        if entries:
            run_start, first_val = entries[0]
            run_buf = bytearray([first_val])
            for addr, val in entries[1:]:
                if addr == run_start + len(run_buf):
                    run_buf.append(val)
                else:
                    self._sparse.put_bytes(run_start, run_buf)
                    run_start = addr
                    run_buf = bytearray([val])
            self._sparse.put_bytes(run_start, run_buf)

        if has_start_addr:
            self.start_addr = parsed_sa

    def readfile(self, fobj: Any, format: str = "hex") -> None:
        if format == "hex":
            if isinstance(fobj, (str, Path)):
                content: Buffer | str = Path(fobj).read_bytes()
            elif hasattr(fobj, "read"):
                content = fobj.read()
            else:
                raise TypeError(f"Cannot read from object: {type(fobj)}")
            self._sparse = SparseHex.from_bytes(content)
        elif format == "bin":
            self.loadbin(fobj)
        else:
            raise ValueError(f'format should be either "hex" or "bin"; got {format!r} instead')

    def loadfile(self, fobj: Any, format: str = "hex") -> None:
        self.readfile(fobj, format=format)

    def fromfile(self, fobj: Any, format: str) -> None:
        self.loadfile(fobj, format=format)

    def loadhex(self, fobj: Any) -> None:
        self.readfile(fobj, format="hex")

    def loadbin(self, fobj: Any, offset: int = 0) -> None:
        if isinstance(fobj, (str, Path)):
            data = Path(fobj).read_bytes()
        elif hasattr(fobj, "read"):
            data = fobj.read()
        else:
            raise TypeError(f"Cannot read binary from {type(fobj)}")
        self._sparse.put_bytes(offset, data)

    def write_hex_file(
        self,
        f: Any,
        write_start_addr: bool = True,
        eolstyle: str = "native",
        byte_count: int = 16,
    ) -> None:
        if eolstyle not in ("native", "CRLF"):
            raise ValueError(f"wrong eolstyle {eolstyle!r}")
        if (
            isinstance(byte_count, bool)
            or not isinstance(byte_count, int)
            or not (1 <= byte_count <= 255)
        ):
            raise ValueError(f"wrong byte_count value: {byte_count}")

        if eolstyle == "CRLF":
            line_ending = (
                "\n" if isinstance(f, io.TextIOWrapper) and sys.platform == "win32" else "\r\n"
            )
        else:
            line_ending = "\n" if isinstance(f, io.TextIOBase) else os.linesep

        hex_bytes = self._sparse.to_bytes(
            line_ending=line_ending,
            write_start_addr=write_start_addr,
            record_size=byte_count,
        )

        if isinstance(f, (str, Path)):
            Path(f).write_bytes(hex_bytes)
        elif isinstance(f, io.TextIOBase):
            f.write(hex_bytes.decode("ascii"))
        elif hasattr(f, "write"):
            f.write(hex_bytes)
        else:
            raise TypeError(f"Cannot write to {type(f)}")

    def tofile(self, fobj: Any, format: str, byte_count: int = 16) -> None:
        if format == "hex":
            self.write_hex_file(fobj, byte_count=byte_count)
        elif format == "bin":
            self.tobinfile(fobj)
        else:
            raise ValueError(f'format should be either "hex" or "bin"; got {format!r} instead')

    def dump(self, tofile: Any = None, width: int = 16, withpadding: bool = False) -> None:
        """Write a human-readable hex and ASCII dump matching intelhex.IntelHex.dump()."""
        if isinstance(width, bool) or not isinstance(width, int) or width < 1:
            raise ValueError("width must be a positive integer.")

        if tofile is None:
            self._dump_to(sys.stdout, width=width, withpadding=withpadding)
        elif isinstance(tofile, (str, Path)):
            with Path(tofile).open("w", encoding="ascii") as out:
                self._dump_to(out, width=width, withpadding=withpadding)
        elif hasattr(tofile, "write"):
            self._dump_to(tofile, width=width, withpadding=withpadding)
        else:
            raise TypeError(f"Cannot dump to {type(tofile)}")

    def _dump_to(self, out: Any, *, width: int, withpadding: bool) -> None:
        sa = self.start_addr
        if sa is not None:
            cs = sa.get("CS")
            ip = sa.get("IP")
            eip = sa.get("EIP")
            if eip is not None and cs is None and ip is None:
                out.write(f"EIP = 0x{eip:08X}\n")
            elif eip is None and cs is not None and ip is not None:
                out.write(f"CS = 0x{cs:04X}, IP = 0x{ip:04X}\n")
            else:
                out.write(f"start_addr = {sa!r}\n")

        segments = self._sparse.segments
        if not segments:
            return

        minaddr = segments[0].address
        maxaddr = segments[-1].end - 1
        startaddr = (minaddr // width) * width
        endaddr = ((maxaddr // width) + 1) * width
        maxdigits = max(len(hex(endaddr)) - 2, 4)
        pad = self.padding if withpadding else None

        seg_idx = 0
        num_segs = len(segments)
        for row_addr in range(startaddr, endaddr, width):
            hex_parts = [f"{row_addr:0{maxdigits}X} "]
            ascii_chars: list[str] = []
            for j in range(width):
                addr = row_addr + j
                while seg_idx < num_segs and segments[seg_idx].end <= addr:
                    seg_idx += 1
                seg = segments[seg_idx] if seg_idx < num_segs else None
                if seg is not None and seg.address <= addr < seg.end:
                    val: int | None = seg.data[addr - seg.address]
                else:
                    val = pad

                if val is not None:
                    hex_parts.append(f" {val:02X}")
                    ascii_chars.append(chr(val) if 32 <= val < 127 else ".")
                else:
                    hex_parts.append(" --")
                    ascii_chars.append(" ")
            hex_parts.append(f"  |{''.join(ascii_chars)}|\n")
            out.write("".join(hex_parts))

    def gets(self, addr: int, length: int) -> bytes:
        """Read length contiguous mapped bytes starting at addr without padding."""
        data = self._sparse.get_bytes(addr, length, default=None)
        if data is None:
            raise NotEnoughDataError(
                f"Bad access at 0x{addr:X}: not enough data to read {length} contiguous bytes"
            )
        return data

    def puts(self, addr: int, s: Buffer | str) -> None:
        """Write bytes (or latin-1 string) at addr, overwriting existing data."""
        data: Buffer = s.encode("latin1") if isinstance(s, str) else s
        self._sparse.put_bytes(addr, data)

    def tobinfile(
        self,
        fobj: Any,
        start: int | None = None,
        end: int | None = None,
        pad: int | None = None,
        size: int | None = None,
    ) -> None:
        data = self.tobinstr(start=start, end=end, pad=pad, size=size)
        if isinstance(fobj, (str, Path)):
            Path(fobj).write_bytes(data)
        elif hasattr(fobj, "write"):
            fobj.write(data)
        else:
            raise TypeError(f"Cannot write binary to {type(fobj)}")

    def tobinarray(
        self,
        start: int | None = None,
        end: int | None = None,
        pad: int | None = None,
        size: int | None = None,
    ) -> array.array[int]:
        """Mirror intelhex start/end/pad/size resolution; `pad=None` uses `self.padding`."""
        start = _require_optional_int(start, "start")
        end = _require_optional_int(end, "end")
        pad = _require_optional_int(pad, "pad")
        size = _require_optional_int(size, "size")
        if pad is not None and not (0 <= pad <= 255):
            raise ValueError(f"pad byte must be between 0 and 255, got {pad}")
        if size is not None and size <= 0:
            raise ValueError(f"tobinarray: wrong value for size: {size}")
        if not self._sparse.segments and (start is None or end is None):
            return array.array("B")

        if size is not None:
            if start is not None and end is not None:
                raise ValueError("tobinarray: start, end and size cannot all be specified")
            if end is None:
                start = self._sparse.min_address if start is None else start
                end = start + size - 1
            else:
                start = end - size + 1
                if start < 0:
                    raise ValueError(f"tobinarray: invalid size {size} for end address {end}")
        else:
            start = self._sparse.min_address if start is None else start
            end = self._sparse.max_address - 1 if end is None else end
            if start > end:
                start, end = end, start

        fill = self.padding if pad is None else pad
        raw = self._sparse.get_bytes(start, end - start + 1, default=fill)
        assert raw is not None
        return array.array("B", raw)

    def tobinstr(
        self,
        start: int | None = None,
        end: int | None = None,
        pad: int | None = None,
        size: int | None = None,
    ) -> bytes:
        return bytes(self.tobinarray(start=start, end=end, pad=pad, size=size))

    def minaddr(self) -> int | None:
        if not self._sparse.segments:
            return None
        return self._sparse.min_address

    def maxaddr(self) -> int | None:
        if not self._sparse.segments:
            return None
        return self._sparse.segments[-1].end - 1

    def addresses(self) -> Iterator[int]:
        for seg in self._sparse.segments:
            yield from range(seg.address, seg.end)

    def segments(self) -> list[tuple[int, int]]:
        return [(seg.address, seg.end) for seg in self._sparse.segments]

    def todict(self) -> dict[int | str, int | dict[str, int]]:
        result: dict[int | str, int | dict[str, int]] = {
            addr: val for addr, val in self._sparse.items()
        }
        if self.start_addr:
            result["start_addr"] = dict(self.start_addr)
        return result

    def pydict(self) -> dict[int | str, int | dict[str, int]]:
        return self.todict()

    def __len__(self) -> int:
        return len(self._sparse)

    def __contains__(self, address: int) -> bool:
        return address in self._sparse

    def __iter__(self) -> Iterator[int]:
        return self.addresses()

    def __getitem__(self, key: int | slice) -> Any:
        if isinstance(key, int) and not isinstance(key, bool):
            if key < 0:
                raise TypeError("Address should be >= 0.")
            if key in self._sparse:
                return self._sparse[key]
            return self.padding
        if isinstance(key, slice):
            return self._slice(key)
        raise TypeError(f"Invalid key type: {type(key)}")

    def _slice(self, key: slice) -> IntelHex:
        raw_start = _require_optional_int(key.start, "slice start")
        raw_stop = _require_optional_int(key.stop, "slice stop")
        raw_step = _require_optional_int(key.step, "slice step")
        step = 1 if raw_step is None else raw_step
        if step == 0:
            raise ValueError("slice step cannot be zero")
        sub = IntelHex()
        sub.padding = self.padding
        if not self._sparse.segments:
            return sub
        start = self._sparse.min_address if raw_start is None else raw_start
        stop = self._sparse.max_address if raw_stop is None else raw_stop
        if step == 1:
            self._slice_contiguous(sub, start, stop)
        elif step > 1:
            self._slice_step_forward(sub, start, stop, step)
        elif start > stop:
            self._slice_step_reverse(sub, start, stop, -step)
        return sub

    def _slice_contiguous(self, sub: IntelHex, start: int, stop: int) -> None:
        for seg in self._sparse.segments:
            seg_start = max(seg.address, start)
            seg_end = min(seg.end, stop)
            if seg_start >= seg_end:
                continue
            offset = seg_start - seg.address
            sub._sparse.put_bytes(seg_start, seg.data[offset : offset + seg_end - seg_start])

    def _slice_step_forward(self, sub: IntelHex, start: int, stop: int, step: int) -> None:
        for seg in self._sparse.segments:
            seg_start = max(seg.address, start)
            seg_end = min(seg.end, stop)
            if seg_start >= seg_end:
                continue
            rem = (seg_start - start) % step
            first = seg_start if rem == 0 else seg_start + (step - rem)
            for addr in range(first, seg_end, step):
                sub._sparse.put_bytes(addr, bytes([seg.data[addr - seg.address]]))

    def _slice_step_reverse(self, sub: IntelHex, start: int, stop: int, abs_step: int) -> None:
        for seg in self._sparse.segments:
            lo = max(seg.address, stop + 1)
            hi = min(seg.end - 1, start)
            if lo > hi:
                continue
            rem = (start - hi) % abs_step
            highest = hi if rem == 0 else hi - (abs_step - rem)
            if highest < lo:
                continue
            lowest = highest - ((highest - lo) // abs_step) * abs_step
            for addr in range(lowest, highest + 1, abs_step):
                sub._sparse.put_bytes(addr, bytes([seg.data[addr - seg.address]]))

    def __delitem__(self, key: int | slice) -> None:
        if isinstance(key, int) and not isinstance(key, bool):
            if key < 0:
                raise TypeError("Address should be >= 0.")
            if key not in self._sparse:
                raise KeyError(key)
            self._sparse.delete_region(key, 1)
            return

        if isinstance(key, slice):
            raw_start = _require_optional_int(key.start, "slice start")
            raw_stop = _require_optional_int(key.stop, "slice stop")
            raw_step = _require_optional_int(key.step, "slice step")
            step = 1 if raw_step is None else raw_step
            if step == 0:
                raise ValueError("slice step cannot be zero")
            if not self._sparse.segments:
                return
            start = self._sparse.min_address if raw_start is None else raw_start
            stop = self._sparse.max_address if raw_stop is None else raw_stop
            if step == 1:
                del_start = max(start, 0)
                if stop > del_start:
                    self._sparse.delete_region(del_start, stop - del_start)
                return
            if step > 1:
                if stop <= start:
                    return
                lo_bound = max(start, 0)
                hi_bound = stop
                abs_step = step
            else:
                if start <= stop:
                    return
                lo_bound = max(stop + 1, 0)
                hi_bound = start + 1
                abs_step = -step
            if abs_step == 1:
                if hi_bound > lo_bound:
                    self._sparse.delete_region(lo_bound, hi_bound - lo_bound)
                return

            new_segments: list[Segment] = []
            for seg in self._sparse.segments:
                if seg.end <= lo_bound or seg.address >= hi_bound:
                    new_segments.append(seg)
                    continue
                ov_start = max(seg.address, lo_bound)
                ov_end = min(seg.end, hi_bound)
                first_del = ov_start + ((start - ov_start) % abs_step)
                cursor = seg.address
                for del_addr in range(first_del, ov_end, abs_step):
                    if cursor < del_addr:
                        new_segments.append(
                            Segment(
                                cursor,
                                bytearray(seg.data[cursor - seg.address : del_addr - seg.address]),
                            )
                        )
                    cursor = del_addr + 1
                if cursor < seg.end:
                    new_segments.append(
                        Segment(cursor, bytearray(seg.data[cursor - seg.address :]))
                    )
            self._sparse.segments = new_segments
            return

        raise TypeError(f"Invalid key type: {type(key)}")

    def __setitem__(self, key: int | slice, value: int | Buffer | Sequence[int]) -> None:
        if isinstance(key, int) and not isinstance(key, bool):
            if key < 0:
                raise TypeError("Address should be >= 0.")
            if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 255):
                raise ValueError("Byte value must be integer in 0..255")
            self._sparse.put_bytes(key, bytes([value]))
        elif isinstance(key, slice):
            raw_start = _require_optional_int(key.start, "slice start")
            raw_stop = _require_optional_int(key.stop, "slice stop")
            raw_step = _require_optional_int(key.step, "slice step")
            step = 1 if raw_step is None else raw_step
            if step == 0:
                raise ValueError("slice step cannot be zero")

            data: memoryview | bytearray
            if isinstance(value, Buffer):
                data = _as_byte_view(value)
            elif isinstance(value, Sequence) and not isinstance(value, str):
                validated = bytearray()
                for b in value:
                    if isinstance(b, bool) or not isinstance(b, int) or not (0 <= b <= 255):
                        raise ValueError("Byte value must be integer in 0..255")
                    validated.append(b)
                data = validated
            else:
                raise TypeError("Buffer or sequence of byte integers required for slice assignment")

            n = len(data)
            if raw_start is None and raw_stop is None:
                raise TypeError("Unsupported address range")
            if raw_start is None:
                assert raw_stop is not None
                start = raw_stop - n * step
                stop = raw_stop
            elif raw_stop is None:
                start = raw_start
                stop = raw_start + n * step
            else:
                start = raw_start
                stop = raw_stop

            if step == 1:
                if start < 0 or stop < 0:
                    raise ValueError("Negative slice addresses are not supported")
                if stop - start != n:
                    raise ValueError("Slice length must match data size")
                self._sparse.put_bytes(start, data)
            else:
                addrs = range(start, stop, step)
                if len(addrs) != n:
                    raise ValueError("Slice length must match data size")
                if n > 0 and (addrs[0] < 0 or addrs[-1] < 0):
                    raise ValueError("Negative slice addresses are not supported")
                for addr, byte_val in zip(addrs, data, strict=True):
                    self._sparse.put_bytes(addr, bytes([byte_val]))
        else:
            raise TypeError(f"Invalid key type: {type(key)}")
