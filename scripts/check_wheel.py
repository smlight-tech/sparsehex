# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0
"""Verify built sparsehex wheels for abi3 tags, path/host leaks, and target ABI."""

from __future__ import annotations

import argparse
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

_LOCAL_PATHS = r"/h[o]me/|/U[s]ers/|/r[o]ot/|[A-Za-z]:\\U[s]ers\\|/usr/local/s[r]c"
_INTERNAL_HOSTS = r"\.smlight\.[t]ech|smlight\.[i]nternal"
_LOCAL_PATHS_RE = re.compile(_LOCAL_PATHS, re.IGNORECASE)
_INTERNAL_HOSTS_RE = re.compile(_INTERNAL_HOSTS, re.IGNORECASE)
_BANNED = re.compile(f"{_LOCAL_PATHS}|{_INTERNAL_HOSTS}", re.IGNORECASE)
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
_GLIBC_VERSION = re.compile(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?")
_VERNEED_FILE = re.compile(r"File:\s+(\S+)")
_VERNEED_NAME = re.compile(r"Name:\s+(GLIBC_\d+\.\d+(?:\.\d+)?)")
_LIBGCC_SONAME = re.compile(r"libgcc_s(?:-[0-9a-f]+)?\.so\.1")
_REQUIRED_SDIST_FILES = (
    "PKG-INFO",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "LICENSE",
    "README.md",
    "src/lib.rs",
    "src/sparsehex/__init__.py",
    "src/sparsehex/py.typed",
)
_DISALLOWED_SDIST_PARTS = {".git", "dist", "target", ".venv", "__pycache__"}
_DISALLOWED_SDIST_SUFFIXES = (".pyc", ".pyo", ".so", ".pyd", ".dll", ".dylib", ".whl")

_LINUX_ELF_SPECS: dict[str, tuple[str, str, str | None, bool]] = {
    "x86_64-unknown-linux-gnu": (r"Class:\s*ELF64", r"Machine:.*X86-64", None, False),
    "aarch64-unknown-linux-gnu": (r"Class:\s*ELF64", r"Machine:.*AArch64", None, False),
    "armv7-unknown-linux-gnueabihf": (
        r"Class:\s*ELF32",
        r"Machine:.*ARM",
        r"hard-float ABI",
        False,
    ),
    "riscv64gc-unknown-linux-gnu": (
        r"Class:\s*ELF64",
        r"Machine:.*RISC-V",
        r"double-float ABI",
        False,
    ),
    "x86_64-unknown-linux-musl": (r"Class:\s*ELF64", r"Machine:.*X86-64", None, True),
    "aarch64-unknown-linux-musl": (r"Class:\s*ELF64", r"Machine:.*AArch64", None, True),
    "armv7-unknown-linux-musleabihf": (
        r"Class:\s*ELF32",
        r"Machine:.*ARM",
        r"hard-float ABI",
        True,
    ),
}

_DARWIN_ARCHS: dict[str, str] = {
    "x86_64-apple-darwin": "x86_64",
    "aarch64-apple-darwin": "arm64",
}

_WINDOWS_PE_MACHINES: dict[str, int] = {
    "x86_64-pc-windows-msvc": 0x8664,
    "aarch64-pc-windows-msvc": 0xAA64,
}


def _extension_members(names: list[str]) -> list[str]:
    return [
        name
        for name in names
        if name.startswith("sparsehex/_accel") and name.endswith((".so", ".pyd"))
    ]


def _check_pe_machine(binary: Path, expected_machine: int, label: str) -> str | None:
    data = binary.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return f"{label}: invalid PE header"
    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 6 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return f"{label}: missing PE signature"
    (machine,) = struct.unpack_from("<H", data, pe_offset + 4)
    if machine != expected_machine:
        return f"{label}: PE machine 0x{machine:04x} != expected 0x{expected_machine:04x}"
    return None


def _unexpected_musl_glibc_refs(versions: str) -> list[str]:
    """Return GLIBC_* verneed entries other than Alpine libgcc_s*.so.1's GLIBC_2.0 unwind tag.

    On aarch64-unknown-linux-musl, rustc's unwind crate explicitly links Alpine's musl-native
    libgcc_s.so.1 (vendored by auditwheel as libgcc_s-<hash>.so.1), which carries GCC's
    historic libgcc-std.ver GLIBC_2.0 unwind version tag despite having zero glibc dependency.
    """
    current_file = ""
    unexpected: list[str] = []
    for line in versions.splitlines():
        file_match = _VERNEED_FILE.search(line)
        if file_match is not None:
            current_file = file_match.group(1)
            continue
        name_match = _VERNEED_NAME.search(line)
        if name_match is not None:
            sym_ver = name_match.group(1)
            if not (_LIBGCC_SONAME.fullmatch(current_file) and sym_ver == "GLIBC_2.0"):
                unexpected.append(f"{current_file}:{sym_ver}" if current_file else sym_ver)
    return sorted(set(unexpected))


def _check_elf(
    binary: Path,
    *,
    target: str | None,
    max_glibc: tuple[int, int, int] | None,
    label: str,
) -> list[str]:
    errors: list[str] = []
    header = subprocess.check_output(["readelf", "-h", str(binary)], text=True)

    if target is not None:
        elf_class, machine, abi_flag, is_musl = _LINUX_ELF_SPECS[target]
        if not re.search(elf_class, header):
            errors.append(f"{label}: ELF header does not match {elf_class}")
        if not re.search(machine, header):
            errors.append(f"{label}: ELF header does not match {machine}")
        if abi_flag is not None and not re.search(abi_flag, header):
            errors.append(f"{label}: ELF header missing {abi_flag}")
        if is_musl:
            dynamic = subprocess.check_output(["readelf", "-d", str(binary)], text=True)
            if not re.search(r"NEEDED.*\[libc\.(so|musl)", dynamic):
                errors.append(f"{label}: musl binary does not dynamically link libc.so/libc.musl")
            if re.search(r"NEEDED.*\[(libc\.so\.6|ld-linux)", dynamic):
                errors.append(f"{label}: musl binary unexpectedly links glibc/ld-linux")
            versions = subprocess.check_output(["readelf", "-V", "-W", str(binary)], text=True)
            glibc_refs = _unexpected_musl_glibc_refs(versions)
            if glibc_refs:
                errors.append(
                    f"{label}: musl binary unexpectedly references GLIBC symbols: {glibc_refs}"
                )

    if max_glibc is not None:
        versions = subprocess.check_output(["readelf", "-V", "-W", str(binary)], text=True)
        too_new = sorted(
            {
                m.group(0)
                for m in _GLIBC_VERSION.finditer(versions)
                if tuple(int(x or 0) for x in m.groups()) > max_glibc
            }
        )
        if too_new:
            ceiling = ".".join(str(x) for x in max_glibc[:2])
            errors.append(f"{label}: glibc symbols exceed {ceiling} ceiling: {too_new}")

    return errors


def _check_target_binary(
    binary: Path,
    *,
    target: str | None,
    max_glibc: tuple[int, int, int] | None,
    label: str,
) -> list[str]:
    if target is None:
        if max_glibc is not None:
            return _check_elf(binary, target=None, max_glibc=max_glibc, label=label)
        return []

    if target in _LINUX_ELF_SPECS:
        return _check_elf(binary, target=target, max_glibc=max_glibc, label=label)

    if target in _DARWIN_ARCHS:
        if max_glibc is not None:
            return [f"{label}: --max-glibc only applies to Linux ELF targets"]
        expected_arch = _DARWIN_ARCHS[target]
        if not shutil.which("lipo"):
            return [f"{label}: lipo is required to verify Mach-O target {target}"]
        archs = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split()
        if expected_arch not in archs:
            return [f"{label}: Mach-O arches {archs!r} do not include {expected_arch}"]
        return []

    if target in _WINDOWS_PE_MACHINES:
        if max_glibc is not None:
            return [f"{label}: --max-glibc only applies to Linux ELF targets"]
        if binary.suffix != ".pyd":
            return [f"{label}: expected .pyd extension on Windows"]
        err = _check_pe_machine(binary, _WINDOWS_PE_MACHINES[target], label)
        return [err] if err else []

    return [f"unsupported --target {target!r}"]


def check_wheel(
    wheel: Path,
    *,
    target: str | None = None,
    max_glibc: tuple[int, int, int] | None = None,
) -> list[str]:
    found: list[str] = []
    if "-cp312-abi3-" not in wheel.name:
        found.append(f"{wheel.name}: expected -cp312-abi3- wheel tag")

    with zipfile.ZipFile(wheel) as archive:
        names = [info.filename for info in archive.infolist()]
        for name in names:
            if name.startswith(("/", "\\")) or ".." in Path(name).parts or _BANNED.search(name):
                found.append(f"{wheel.name}: banned or unsafe member name {name!r}")
            for run in _PRINTABLE.findall(archive.read(name)):
                text = run.decode("ascii")
                match = _BANNED.search(text)
                if match is not None:
                    found.append(f"{wheel.name}:{name}: {match.group(0)} in {text[:160]}")

        extensions = _extension_members(names)
        if not extensions:
            found.append(f"{wheel.name}: missing compiled sparsehex/_accel extension")
        elif target is not None or max_glibc is not None:
            with tempfile.TemporaryDirectory() as tmpdir:
                for ext in extensions:
                    extracted = Path(tmpdir) / Path(ext).name
                    extracted.write_bytes(archive.read(ext))
                    found.extend(
                        _check_target_binary(
                            extracted,
                            target=target,
                            max_glibc=max_glibc,
                            label=f"{wheel.name}:{ext}",
                        )
                    )

    return found


def _scan_sdist_member_data(
    sdist_name: str,
    rel_path: str,
    data: bytes,
) -> list[str]:
    found: list[str] = []
    if rel_path == ".cargo/config.toml":
        for line_no, raw_line in enumerate(data.splitlines(), start=1):
            line = raw_line.decode("utf-8", errors="replace")
            host_match = _INTERNAL_HOSTS_RE.search(line)
            if host_match is not None:
                found.append(f"{sdist_name}:{rel_path}:{line_no}: {host_match.group(0)}")
            if "--remap-path-prefix=" not in line:
                path_match = _LOCAL_PATHS_RE.search(line)
                if path_match is not None:
                    found.append(f"{sdist_name}:{rel_path}:{line_no}: {path_match.group(0)}")
        return found

    for run in _PRINTABLE.findall(data):
        text = run.decode("ascii")
        match = _BANNED.search(text)
        if match is not None:
            found.append(f"{sdist_name}:{rel_path}: {match.group(0)} in {text[:160]}")
    return found


def check_sdist(sdist: Path) -> list[str]:
    found: list[str] = []
    seen_files: set[str] = set()
    root_dir: str | None = None

    with tarfile.open(sdist, "r:gz") as archive:
        for member in archive.getmembers():
            parts = PurePosixPath(member.name).parts
            if (
                member.name.startswith(("/", "\\"))
                or "\\" in member.name
                or ".." in parts
                or _BANNED.search(member.name)
            ):
                found.append(f"{sdist.name}: banned or unsafe member name {member.name!r}")
                continue
            if not (member.isreg() or member.isdir()):
                found.append(f"{sdist.name}: disallowed non-regular member {member.name!r}")
                continue
            if not parts or not parts[0].startswith("sparsehex-"):
                found.append(f"{sdist.name}: unexpected top-level path {member.name!r}")
                continue
            if root_dir is None:
                root_dir = parts[0]
            elif parts[0] != root_dir:
                found.append(
                    f"{sdist.name}: multiple top-level directories ({root_dir}, {parts[0]})"
                )
                continue

            rel_parts = parts[1:]
            rel_path = "/".join(rel_parts)
            if any(part in _DISALLOWED_SDIST_PARTS for part in rel_parts) or member.name.endswith(
                _DISALLOWED_SDIST_SUFFIXES
            ):
                found.append(f"{sdist.name}: unwanted artifact in sdist: {rel_path!r}")
                continue

            if member.isreg():
                seen_files.add(rel_path)
                extracted = archive.extractfile(member)
                if extracted is None:
                    found.append(f"{sdist.name}: failed to read {rel_path!r}")
                    continue
                with extracted:
                    found.extend(_scan_sdist_member_data(sdist.name, rel_path, extracted.read()))

    for required in _REQUIRED_SDIST_FILES:
        if required not in seen_files:
            found.append(f"{sdist.name}: missing required file {required!r}")

    return found


def _parse_max_glibc(raw: str | None) -> tuple[int, int, int] | None:
    if raw is None:
        return None
    parts = raw.split(".")
    if len(parts) not in (2, 3) or not all(part.isdigit() for part in parts):
        raise SystemExit(f"invalid --max-glibc version {raw!r} (expected X.Y or X.Y.Z)")
    major, minor = int(parts[0]), int(parts[1])
    patch = int(parts[2]) if len(parts) == 3 else 0
    return (major, minor, patch)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target", help="Expected Rust target triple for compiled extension checks."
    )
    parser.add_argument(
        "--max-glibc", help="Maximum allowed GLIBC_X.Y version on Linux ELF targets."
    )
    parser.add_argument(
        "--sdist",
        action="store_true",
        help="Verify source distribution tarballs instead of wheels.",
    )
    parser.add_argument("archives", nargs="+", type=Path, help="Distribution archives to verify.")
    args = parser.parse_args(argv)

    if args.sdist and (args.target is not None or args.max_glibc is not None):
        raise SystemExit("--sdist cannot be combined with --target or --max-glibc")

    max_glibc = _parse_max_glibc(args.max_glibc)
    all_errors: list[str] = []
    for archive in args.archives:
        if args.sdist:
            all_errors.extend(check_sdist(archive))
        else:
            all_errors.extend(check_wheel(archive, target=args.target, max_glibc=max_glibc))

    for err in all_errors:
        print(err, file=sys.stderr)
    if all_errors:
        return 1

    if args.sdist:
        print(f"{len(args.archives)} sdist(s) passed structure and leak checks")
    else:
        print(f"{len(args.archives)} wheel(s) passed abi3, leak, and binary checks")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
