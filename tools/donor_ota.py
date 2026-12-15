"""Extract and verify signed NS6548/3252 donor bootchain inputs from Amazon's OTA.

Zero external dependencies: parses Android Brillo CrAU v2 payload.bin directly
from either a local OTA ZIP/.bin file or via HTTP Range requests against the
official Amazon CloudFront OTA URL (~2.2 MiB transferred instead of ~104 MiB).
"""
from __future__ import annotations

import argparse
import bz2
import hashlib
import io
import json
import lzma
import os
import struct
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from firmware_profile import DEFAULT_DONOR_CACHE, DONOR_OTA, RECOVERY_KERNEL_OTA

DEFAULT_URL = DONOR_OTA["url"]
PRELOADER_NAME = "preloader_donor.img"
ATF_NAME = "donor_atf.bin"
KERNEL_NAME = "zImage-dtb"
LK_NAME = "lk_donor.img"
PRELOADER_SHA = DONOR_OTA["preloader_sha256"]
PRELOADER_SIZE = DONOR_OTA["preloader_size"]
ATF_SHA = DONOR_OTA["atf_sha256"]
ATF_SIZE = DONOR_OTA["atf_size"]
# Recovery bundles use the Fire OS 6574.1 (NS65741/8149) kernel: it contains
# both crumpet-pvt and doebrite-pvt DTBs and supports zstd SquashFS used by
# current FireOS system images. The NS6548/3252 OTA stays pinned for the
# Crumpet donor preloader/ATF bootchain patch.
KERNEL_SHA = RECOVERY_KERNEL_OTA["boot_kernel_sha256"]
KERNEL_SIZE = RECOVERY_KERNEL_OTA["boot_kernel_size"]
KERNEL_URL = RECOVERY_KERNEL_OTA["url"]
LK_SHA = DONOR_OTA["lk_sha256"]
LK_SIZE = DONOR_OTA["lk_size"]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_donor_pair(preloader: bytes, atf: bytes) -> tuple[bytes, bytes]:
    if len(preloader) != PRELOADER_SIZE or _sha(preloader) != PRELOADER_SHA:
        raise ValueError(
            f"donor preloader mismatch (expected {PRELOADER_SIZE} bytes, sha256 {PRELOADER_SHA})"
        )
    if len(atf) < ATF_SIZE:
        raise ValueError(f"donor ATF too short ({len(atf)} < {ATF_SIZE} bytes)")
    atf = atf[:ATF_SIZE]
    if _sha(atf) != ATF_SHA:
        raise ValueError(
            f"donor ATF mismatch (expected {ATF_SIZE} bytes, sha256 {ATF_SHA})"
        )
    return preloader, atf


def verify_kernel(kernel: bytes) -> bytes:
    if len(kernel) != KERNEL_SIZE or _sha(kernel) != KERNEL_SHA:
        raise ValueError(
            f"donor kernel mismatch (expected {KERNEL_SIZE} bytes, sha256 {KERNEL_SHA})"
        )
    if kernel[0x24:0x28] != bytes.fromhex("18286f01"):
        raise ValueError("donor kernel is not an ARM zImage")
    return kernel


def verify_lk(lk: bytes) -> bytes:
    if len(lk) != LK_SIZE or _sha(lk) != LK_SHA:
        raise ValueError(
            f"donor lk mismatch (expected {LK_SIZE} bytes, sha256 {LK_SHA})"
        )
    return lk


def extract_kernel_from_boot(boot_img: bytes) -> bytes:
    if len(boot_img) < 0x800 or boot_img[:8] != b"ANDROID!":
        raise ValueError("OTA boot partition does not start with ANDROID! header")
    kernel_size = struct.unpack_from("<I", boot_img, 8)[0]
    page_size = struct.unpack_from("<I", boot_img, 36)[0]
    if page_size < 0x800 or page_size + kernel_size > len(boot_img):
        raise ValueError("invalid ANDROID! boot kernel geometry")
    raw = boot_img[page_size:page_size + kernel_size]
    if raw[:4] == b"\x88\x16\x88\x58" and len(raw) > 0x200:
        raw = raw[0x200:]
    return verify_kernel(raw)


def _read_varint(buf: bytes, index: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = buf[index]
        index += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, index
        shift += 7
        if shift > 63:
            raise ValueError("invalid protobuf varint in CrAU manifest")


def _parse_proto(buf: bytes) -> list[tuple[int, int, object]]:
    fields = []
    index = 0
    end = len(buf)
    while index < end:
        tag, index = _read_varint(buf, index)
        field_no, wire = tag >> 3, tag & 7
        if wire == 0:
            val, index = _read_varint(buf, index)
        elif wire == 1:
            val = buf[index:index + 8]
            index += 8
        elif wire == 2:
            length, index = _read_varint(buf, index)
            val = buf[index:index + length]
            index += length
        elif wire == 5:
            val = buf[index:index + 4]
            index += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        fields.append((field_no, wire, val))
    return fields


def _parse_crau_manifest(read_range, payload_offset: int) -> tuple[int, int, dict[str, tuple[int, list[bytes]]]]:
    header = read_range(payload_offset, 24)
    if len(header) != 24 or header[:4] != b"CrAU":
        raise ValueError("OTA payload.bin does not start with CrAU magic")
    version, manifest_len, sig_len = struct.unpack_from(">QQI", header, 4)
    if version != 2 or not (0 < manifest_len <= 16 * 1024 * 1024):
        raise ValueError(f"unsupported CrAU payload version/manifest ({version}, {manifest_len})")
    manifest = read_range(payload_offset + 24, manifest_len)
    if len(manifest) != manifest_len:
        raise ValueError("truncated CrAU manifest")
    blob_base = payload_offset + 24 + manifest_len + sig_len
    block_size = 4096
    partitions: dict[str, tuple[int, list[bytes]]] = {}
    for field_no, _wire, val in _parse_proto(manifest):
        if field_no == 3:
            block_size = int(val)
        elif field_no == 13:
            pfields = _parse_proto(val)
            name = next((v.decode("utf-8") for f, _w, v in pfields if f == 1), None)
            if not name:
                continue
            ops = [v for f, _w, v in pfields if f == 8]
            size = 0
            for f, _w, v in pfields:
                if f == 7:
                    for nf, _nw, nv in _parse_proto(v):
                        if nf == 1:
                            size = int(nv)
            partitions[name] = (size, ops)
    return block_size, blob_base, partitions


def _extract_partition(read_range, block_size: int, blob_base: int,
                       part_info: tuple[int, list[bytes]], max_bytes: int | None = None) -> bytes:
    new_size, ops = part_info
    target_size = new_size if max_bytes is None else min(new_size, max_bytes)
    out = bytearray(target_size)
    for op_bytes in ops:
        op_fields = _parse_proto(op_bytes)
        op_type = next((int(v) for f, _w, v in op_fields if f == 1), 0)
        data_offset = next((int(v) for f, _w, v in op_fields if f == 2), 0)
        data_length = next((int(v) for f, _w, v in op_fields if f == 3), 0)
        dst_extents = []
        for f, _w, v in op_fields:
            if f == 6:
                ef = {efno: int(ev) for efno, _ew, ev in _parse_proto(v)}
                dst_extents.append((ef.get(1, 0), ef.get(2, 0)))
        if not dst_extents:
            continue
        if max_bytes is not None and all(sb * block_size >= max_bytes for sb, _nb in dst_extents):
            continue
        raw = read_range(blob_base + data_offset, data_length) if data_length else b""
        if len(raw) != data_length:
            raise ValueError("truncated CrAU operation payload")
        if op_type == 0:  # REPLACE
            decoded = raw
        elif op_type == 1:  # REPLACE_BZ
            decoded = bz2.decompress(raw)
        elif op_type == 6:  # ZERO
            decoded = bytes(sum(nb for _, nb in dst_extents) * block_size)
        elif op_type == 8:  # REPLACE_XZ
            decoded = lzma.decompress(raw)
        else:
            raise ValueError(f"unsupported CrAU operation type {op_type}")
        cursor = 0
        for start_block, num_blocks in dst_extents:
            byte_start = start_block * block_size
            byte_len = num_blocks * block_size
            chunk = decoded[cursor:cursor + byte_len]
            cursor += byte_len
            if byte_start < target_size:
                copy_end = min(target_size, byte_start + len(chunk))
                out[byte_start:copy_end] = chunk[:copy_end - byte_start]
    return bytes(out)


def _find_stored_payload_offset(read_range) -> int:
    head = read_range(0, 64)
    if len(head) < 30 or head[:4] != b"PK\x03\x04":
        raise ValueError("OTA archive does not start with a ZIP local header")
    _ver, _flags, method, _mt, _md, _crc, _csz, _usz, fn_len, ex_len = struct.unpack_from("<HHHHHIIIHH", head, 4)
    full_head = head if len(head) >= 30 + fn_len + ex_len else read_range(0, 30 + fn_len + ex_len)
    name = full_head[30:30 + fn_len].decode("utf-8", errors="replace")
    if name != "payload.bin" or method != 0:
        raise ValueError(f"first ZIP entry is not uncompressed payload.bin ({name!r}, method={method})")
    return 30 + fn_len + ex_len


def extract_from_crau(read_range, payload_offset: int = 0) -> tuple[bytes, bytes]:
    block_size, blob_base, partitions = _parse_crau_manifest(read_range, payload_offset)
    if "brhgptpl_0" not in partitions or "tee1" not in partitions:
        raise ValueError("CrAU payload is missing brhgptpl_0 or tee1")
    preloader = _extract_partition(read_range, block_size, blob_base, partitions["brhgptpl_0"])
    atf = _extract_partition(read_range, block_size, blob_base, partitions["tee1"], max_bytes=ATF_SIZE)
    return verify_donor_pair(preloader, atf)


def extract_from_ota(ota_path: Path | str) -> tuple[bytes, bytes]:
    path = Path(ota_path)
    with path.open("rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        if magic == b"CrAU":
            def read_raw(start: int, length: int) -> bytes:
                fh.seek(start)
                return fh.read(length)
            return extract_from_crau(read_raw, 0)
        if magic != b"PK\x03\x04":
            raise ValueError(f"unsupported OTA file format: {path}")
        try:
            def read_zip(start: int, length: int) -> bytes:
                fh.seek(start)
                return fh.read(length)
            offset = _find_stored_payload_offset(read_zip)
            return extract_from_crau(read_zip, offset)
        except ValueError:
            pass
    # Fallback for ZIP archives where payload.bin is not the first stored entry.
    with zipfile.ZipFile(path, "r") as zf:
        data = zf.read("payload.bin")
    buf = io.BytesIO(data)
    def read_mem(start: int, length: int) -> bytes:
        buf.seek(start)
        return buf.read(length)
    return extract_from_crau(read_mem, 0)


def save_donor_cache(cache_dir: Path | str, preloader: bytes, atf: bytes) -> Path:
    preloader, atf = verify_donor_pair(preloader, atf)
    folder = Path(cache_dir)
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in ((PRELOADER_NAME, preloader), (ATF_NAME, atf)):
        target = folder / name
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=f".{name}.")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
            os.replace(tmp, target)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    return folder


def download_donor(url: str = DEFAULT_URL, cache_dir: Path | str | None = None,
                   timeout: int = 30) -> tuple[bytes, bytes]:
    """Fetch only the required CrAU byte ranges (~2.2 MiB) from Amazon's OTA CDN."""
    def fetch_range(start: int, length: int) -> bytes:
        req = urllib.request.Request(
            url,
            headers={
                "Range": f"bytes={start}-{start + length - 1}",
                "User-Agent": "crumpet-donor-extractor/1",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status not in (200, 206):
                raise RuntimeError(f"unexpected HTTP status {resp.status}")
            data = resp.read()
            if resp.status == 200:
                return data[start:start + length]
            return data

    offset = _find_stored_payload_offset(fetch_range)
    preloader, atf = extract_from_crau(fetch_range, offset)
    if cache_dir is not None:
        save_donor_cache(cache_dir, preloader, atf)
    return preloader, atf


def _try_load_dir(folder: Path) -> tuple[bytes, bytes] | None:
    if not folder.is_dir():
        return None
    for pl_name, atf_name in ((PRELOADER_NAME, ATF_NAME), ("brhgptpl_0.img", "tee1.img")):
        pl_path, atf_path = folder / pl_name, folder / atf_name
        if pl_path.is_file() and atf_path.is_file():
            return verify_donor_pair(pl_path.read_bytes(), atf_path.read_bytes())
    return None


def load_donor_pair(donor_dir: Path | str | None = None,
                    donor_ota: Path | str | None = None,
                    *,
                    download: bool = False,
                    cache_dir: Path | str | None = DEFAULT_DONOR_CACHE,
                    url: str = DEFAULT_URL) -> tuple[bytes, bytes]:
    if donor_dir is not None:
        found = _try_load_dir(Path(donor_dir))
        if found is None:
            raise FileNotFoundError(
                f"donor files ({PRELOADER_NAME}, {ATF_NAME}) not found in {donor_dir}"
            )
        return found
    env_dir = os.environ.get("CRUMPET_DONOR_DIR")
    if env_dir:
        found = _try_load_dir(Path(env_dir))
        if found is not None:
            return found
    if cache_dir is not None:
        found = _try_load_dir(Path(cache_dir))
        if found is not None:
            return found
    if donor_ota is not None:
        preloader, atf = extract_from_ota(donor_ota)
        if cache_dir is not None:
            save_donor_cache(cache_dir, preloader, atf)
        return preloader, atf
    if download:
        return download_donor(url=url, cache_dir=cache_dir)
    raise FileNotFoundError(
        f"Missing signed {DONOR_OTA['version']} donor bootchain files ({PRELOADER_NAME}, {ATF_NAME}). "
        f"Pass --donor-ota <path-to-NS6548-OTA.bin>, --donor-dir <dir>, or --download-donor "
        f"(fetches ~2.2 MiB from {url})."
    )


def _atomic_write(folder: Path, name: str, content: bytes) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / name
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=f".{name}.")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return target


def _make_range_fetcher(url: str, timeout: int = 30):
    def fetch_range(start: int, length: int) -> bytes:
        req = urllib.request.Request(
            url,
            headers={
                "Range": f"bytes={start}-{start + length - 1}",
                "User-Agent": "echo-mt8167-donor-extractor/1",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status not in (200, 206):
                raise RuntimeError(f"unexpected HTTP status {resp.status}")
            data = resp.read()
            if resp.status == 200:
                return data[start:start + length]
            return data
    return fetch_range


def _open_ota_crau(ota_path: Path | str, fn):
    path = Path(ota_path)
    with path.open("rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        if magic == b"CrAU":
            def read_raw(start: int, length: int) -> bytes:
                fh.seek(start)
                return fh.read(length)
            return fn(read_raw, 0)
        if magic != b"PK\x03\x04":
            raise ValueError(f"unsupported OTA file format: {path}")
        try:
            def read_zip(start: int, length: int) -> bytes:
                fh.seek(start)
                return fh.read(length)
            offset = _find_stored_payload_offset(read_zip)
            return fn(read_zip, offset)
        except ValueError:
            pass
    with zipfile.ZipFile(path, "r") as zf:
        data = zf.read("payload.bin")
    buf = io.BytesIO(data)
    def read_mem(start: int, length: int) -> bytes:
        buf.seek(start)
        return buf.read(length)
    return fn(read_mem, 0)


def extract_kernel_from_crau(read_range, payload_offset: int = 0) -> bytes:
    block_size, blob_base, partitions = _parse_crau_manifest(read_range, payload_offset)
    if "boot" not in partitions:
        raise ValueError("CrAU payload is missing boot partition")
    boot_img = _extract_partition(read_range, block_size, blob_base, partitions["boot"])
    return extract_kernel_from_boot(boot_img)


def extract_lk_from_crau(read_range, payload_offset: int = 0) -> bytes:
    block_size, blob_base, partitions = _parse_crau_manifest(read_range, payload_offset)
    if "lk" not in partitions:
        raise ValueError("CrAU payload is missing lk partition")
    return verify_lk(_extract_partition(read_range, block_size, blob_base, partitions["lk"]))


def extract_kernel_from_ota(ota_path: Path | str) -> bytes:
    return _open_ota_crau(ota_path, extract_kernel_from_crau)


def extract_lk_from_ota(ota_path: Path | str) -> bytes:
    return _open_ota_crau(ota_path, extract_lk_from_crau)


def download_kernel(url: str = KERNEL_URL, cache_dir: Path | str | None = None,
                    timeout: int = 60) -> bytes:
    """Fetch only the CrAU boot partition (~6.6 MiB) and extract verified zImage-dtb."""
    fetch_range = _make_range_fetcher(url, timeout=timeout)
    offset = _find_stored_payload_offset(fetch_range)
    kernel = extract_kernel_from_crau(fetch_range, offset)
    if cache_dir is not None:
        _atomic_write(Path(cache_dir), KERNEL_NAME, kernel)
    return kernel


def download_lk(url: str = DEFAULT_URL, cache_dir: Path | str | None = None,
                timeout: int = 30) -> bytes:
    """Fetch only the CrAU lk partition (~233 KiB) from Amazon's OTA CDN."""
    fetch_range = _make_range_fetcher(url, timeout=timeout)
    offset = _find_stored_payload_offset(fetch_range)
    lk = extract_lk_from_crau(fetch_range, offset)
    if cache_dir is not None:
        _atomic_write(Path(cache_dir), LK_NAME, lk)
    return lk


def load_kernel(donor_dir: Path | str | None = None,
                donor_ota: Path | str | None = None,
                *,
                download: bool = False,
                cache_dir: Path | str | None = DEFAULT_DONOR_CACHE,
                url: str | None = None) -> bytes:
    kernel_url = url or KERNEL_URL
    for folder in (donor_dir, os.environ.get("CRUMPET_DONOR_DIR"), cache_dir):
        if not folder:
            continue
        cand = Path(folder) / KERNEL_NAME
        if cand.is_file():
            return verify_kernel(cand.read_bytes())
        if donor_dir is not None and folder == donor_dir:
            raise ValueError(f"missing {KERNEL_NAME} in {donor_dir}")
    if donor_ota is not None:
        kernel = extract_kernel_from_ota(donor_ota)
        if cache_dir is not None:
            _atomic_write(Path(cache_dir), KERNEL_NAME, kernel)
        return kernel
    if download:
        return download_kernel(url=kernel_url, cache_dir=cache_dir)
    raise FileNotFoundError(
        f"Missing verified {RECOVERY_KERNEL_OTA['version']} stock kernel ({KERNEL_NAME}). "
        f"Run 'python tools/donor_ota.py --download --with-kernel' (fetches ~6.6 MiB from {kernel_url})."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA .bin/.zip or payload.bin")
    group.add_argument("--download", action="store_true", help="download required byte ranges from Amazon's official OTA URL")
    group.add_argument("--check", type=Path, help="verify an existing donor cache directory")
    parser.add_argument("--out", type=Path, default=DEFAULT_DONOR_CACHE, help="output cache directory")
    parser.add_argument("--url", default=None, help="override OTA download URL")
    parser.add_argument("--with-kernel", action="store_true", help="also extract and verify stock zImage-dtb from the OTA boot partition")
    parser.add_argument("--with-lk", action="store_true", help="also extract and verify stock lk from the OTA")
    parser.add_argument("--kernel-only", action="store_true", help="extract/verify only stock zImage-dtb")
    args = parser.parse_args(argv)
    report: dict[str, object] = {"version": RECOVERY_KERNEL_OTA["version"] if args.kernel_only else DONOR_OTA["version"]}
    if args.check:
        dest = args.check
        if not args.kernel_only:
            preloader, atf = load_donor_pair(donor_dir=args.check, cache_dir=None)
            report[PRELOADER_NAME] = {"size": len(preloader), "sha256": _sha(preloader)}
            report[ATF_NAME] = {"size": len(atf), "sha256": _sha(atf)}
        if args.with_kernel or args.kernel_only:
            kernel = load_kernel(donor_dir=args.check, cache_dir=None)
            report[KERNEL_NAME] = {"size": len(kernel), "sha256": _sha(kernel)}
        if args.with_lk:
            lk = verify_lk((args.check / LK_NAME).read_bytes())
            report[LK_NAME] = {"size": len(lk), "sha256": _sha(lk)}
    elif args.ota:
        dest = args.out
        if not args.kernel_only:
            preloader, atf = extract_from_ota(args.ota)
            save_donor_cache(args.out, preloader, atf)
            report[PRELOADER_NAME] = {"size": len(preloader), "sha256": _sha(preloader)}
            report[ATF_NAME] = {"size": len(atf), "sha256": _sha(atf)}
        if args.with_kernel or args.kernel_only:
            kernel = extract_kernel_from_ota(args.ota)
            _atomic_write(args.out, KERNEL_NAME, kernel)
            report[KERNEL_NAME] = {"size": len(kernel), "sha256": _sha(kernel)}
        if args.with_lk:
            lk = extract_lk_from_ota(args.ota)
            _atomic_write(args.out, LK_NAME, lk)
            report[LK_NAME] = {"size": len(lk), "sha256": _sha(lk)}
    else:
        dest = args.out
        if not args.kernel_only:
            preloader, atf = download_donor(url=args.url or DEFAULT_URL, cache_dir=args.out)
            report[PRELOADER_NAME] = {"size": len(preloader), "sha256": _sha(preloader)}
            report[ATF_NAME] = {"size": len(atf), "sha256": _sha(atf)}
        if args.with_kernel or args.kernel_only:
            kernel = download_kernel(url=args.url or KERNEL_URL, cache_dir=args.out)
            report[KERNEL_NAME] = {"size": len(kernel), "sha256": _sha(kernel)}
        if args.with_lk:
            lk = download_lk(url=args.url or DEFAULT_URL, cache_dir=args.out)
            report[LK_NAME] = {"size": len(lk), "sha256": _sha(lk)}
    report["cache_dir"] = str(Path(dest).resolve())
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
