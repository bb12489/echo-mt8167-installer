#!/usr/bin/env python3
"""Build a deterministic, standalone mini-Linux initramfs (gzip/newc cpio).

Works on Windows, Linux, and macOS with Python's standard library only — no
root privileges or host `cpio` binary required. Sets exact Unix permissions
and normalizes shell scripts to LF line endings so they execute reliably on
the target ARM Linux kernel.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import stat
import sys

REPO = Path(__file__).resolve().parents[1]
INITRAMFS_SRC = REPO / "recovery" / "initramfs"
BUSYBOX_ASSET = REPO / "assets" / "root-adb" / "busybox"

BASE_DIRS = (
    "bin",
    "dev",
    "dev/block",
    "dev/crumpet",
    "dev/crumpet/mtd",
    "dev/crumpet/ubi",
    "dev/mtd",
    "dev/pts",
    "dev/usb-ffs",
    "dev/usb-ffs/adb",
    "etc",
    "mnt",
    "proc",
    "sbin",
    "sys",
    "system",
    "system/bin",
    "tmp",
    "usr",
    "usr/bin",
    "data",
    "cache",
    "persist",
)

REQUIRED_ARM_BINARIES = (
    "crumpet-mtd",
    "crumpet-ubi",
    "crumpet-bootchain",
    "crumpet-rollback-mtd",
    "crumpet-rollback-ubi",
    "adbd",
)


def _newc_entry(name: str, data: bytes, mode: int, ino: int, nlink: int = 1) -> bytes:
    encoded = name.encode("utf-8") + b"\0"
    fields = (
        f"{ino:08x}",
        f"{mode:08x}",
        "00000000",  # uid 0
        "00000000",  # gid 0
        f"{nlink:08x}",
        "00000000",  # mtime 0 (deterministic)
        f"{len(data):08x}",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        f"{len(encoded):08x}",
        "00000000",
    )
    header = b"070701" + "".join(fields).encode("ascii")
    assert len(header) == 110
    pad_name = (-(110 + len(encoded))) % 4
    pad_data = (-len(data)) % 4
    return header + encoded + bytes(pad_name) + data + bytes(pad_data)


def _verify_elf(path: Path) -> bytes:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        raise ValueError(f"{path} is not an ELF executable")
    return data


def build_initramfs(
    bin_dir: Path,
    output: Path,
    *,
    busybox_path: Path = BUSYBOX_ASSET,
    initramfs_src: Path = INITRAMFS_SRC,
    allow_missing_adbd: bool = False,
) -> dict:
    entries: list[tuple[str, bytes, int, int]] = []
    ino = 1

    def add_dir(name: str, mode: int = 0o755) -> None:
        nonlocal ino
        entries.append((name, b"", stat.S_IFDIR | mode, ino))
        ino += 1

    def add_file(name: str, data: bytes, mode: int) -> None:
        nonlocal ino
        entries.append((name, data, stat.S_IFREG | mode, ino))
        ino += 1

    def add_symlink(name: str, target: str) -> None:
        nonlocal ino
        entries.append((name, target.encode("utf-8"), stat.S_IFLNK | 0o777, ino))
        ino += 1

    for d in BASE_DIRS:
        add_dir(d, 0o1777 if d == "tmp" else 0o755)

    # BusyBox static ARM binary (GPLv2) + essential sh symlinks
    busybox = _verify_elf(busybox_path)
    add_file("sbin/busybox", busybox, 0o755)
    add_symlink("sbin/sh", "busybox")
    add_symlink("bin/sh", "/sbin/busybox")
    add_symlink("system/bin/sh", "/sbin/busybox")

    # /init and /sbin/* scripts (normalized to LF)
    init_script = (initramfs_src / "init").read_bytes().replace(b"\r\n", b"\n")
    add_file("init", init_script, 0o755)

    sbin_dir = initramfs_src / "sbin"
    for script in sorted(sbin_dir.iterdir()):
        if script.is_file():
            content = script.read_bytes().replace(b"\r\n", b"\n")
            add_file(f"sbin/{script.name}", content, 0o755)

    # Compiled static ARM helpers + adbd
    binary_hashes: dict[str, str] = {
        "busybox": hashlib.sha256(busybox).hexdigest(),
    }
    for name in REQUIRED_ARM_BINARIES:
        path = bin_dir / name
        if not path.is_file():
            if name == "adbd" and allow_missing_adbd:
                continue
            raise FileNotFoundError(
                f"Missing compiled ARM binary: {path}. Run recovery/build_binaries.sh on Linux/CI first."
            )
        blob = _verify_elf(path)
        add_file(f"sbin/{name}", blob, 0o755)
        binary_hashes[name] = hashlib.sha256(blob).hexdigest()

    # Build deterministic newc archive + gzip
    raw = bytearray()
    for name, data, mode, entry_ino in entries:
        nlink = 2 if stat.S_ISDIR(mode) else 1
        raw.extend(_newc_entry(name, data, mode, entry_ino, nlink=nlink))
    raw.extend(_newc_entry("TRAILER!!!", b"", 0, 0, nlink=1))

    compressed = gzip.compress(bytes(raw), compresslevel=9, mtime=0)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(compressed)

    manifest = {
        "format": "echo-mt8167-mini-initramfs-v1",
        "output": output.name,
        "compressed_size": len(compressed),
        "uncompressed_size": len(raw),
        "sha256": hashlib.sha256(compressed).hexdigest(),
        "binaries": binary_hashes,
    }
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path, help="Directory with compiled ARM ELF binaries (crumpet-*, adbd)")
    parser.add_argument("--output", required=True, type=Path, help="Output .cpio.gz path")
    parser.add_argument("--busybox", type=Path, default=BUSYBOX_ASSET)
    parser.add_argument("--manifest", type=Path, help="Optional JSON manifest output path")
    args = parser.parse_args(argv)
    manifest = build_initramfs(args.bin_dir, args.output, busybox_path=args.busybox)
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
