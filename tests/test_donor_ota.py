"""Offline tests for the zero-dependency CrAU v2 donor OTA extractor and cache."""
import bz2
import hashlib
import io
import lzma
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import donor_ota


def _varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _field_varint(fno: int, val: int) -> bytes:
    return _varint((fno << 3) | 0) + _varint(val)


def _field_bytes(fno: int, data: bytes) -> bytes:
    return _varint((fno << 3) | 2) + _varint(len(data)) + data


def _build_crau(partitions: list[tuple[str, bytes, int]]) -> bytes:
    """Build a minimal valid CrAU v2 payload.bin from (name, data, op_type) tuples."""
    block_size = 4096
    blobs = bytearray()
    manifest = bytearray(_field_varint(3, block_size))
    for name, data, op_type in partitions:
        padded = data + bytes((-len(data)) % block_size)
        num_blocks = len(padded) // block_size
        if op_type == 0:
            encoded = padded
        elif op_type == 1:
            encoded = bz2.compress(padded)
        elif op_type == 8:
            encoded = lzma.compress(padded)
        elif op_type == 6:
            encoded = b""
        else:
            raise ValueError(op_type)
        data_off = len(blobs)
        blobs.extend(encoded)
        extent = _field_varint(1, 0) + _field_varint(2, num_blocks)
        op = (
            _field_varint(1, op_type)
            + (_field_varint(2, data_off) + _field_varint(3, len(encoded)) if encoded else b"")
            + _field_bytes(6, extent)
        )
        pinfo = _field_varint(1, len(data))
        part = _field_bytes(1, name.encode()) + _field_bytes(7, pinfo) + _field_bytes(8, op)
        manifest.extend(_field_bytes(13, part))
    sig = b"\x00" * 16
    header = b"CrAU" + struct.pack(">QQI", 2, len(manifest), len(sig))
    return header + bytes(manifest) + sig + bytes(blobs)


def _build_ota_zip(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("payload.bin", payload)
        zf.writestr("META-INF/com/android/metadata", b"post-build=test\n")
    return buf.getvalue()


class DonorOtaChecks(unittest.TestCase):
    def test_recovery_kernel_ota_profile_is_pinned(self):
        self.assertEqual(donor_ota.KERNEL_SHA,
                         "9feec449569221dd7830ecc4b60b7bd0024730a1e29aac5f2405b6136a3ca9ef")
        self.assertEqual(donor_ota.KERNEL_SIZE, 6184759)
        self.assertEqual(donor_ota.RECOVERY_KERNEL_OTA["boot_kernel_sha256"], donor_ota.KERNEL_SHA)
        self.assertIn("update-kindle-doebrite-NS65741", donor_ota.KERNEL_URL)
        self.assertEqual(donor_ota.PRELOADER_SHA, donor_ota.DONOR_OTA["preloader_sha256"])

    def setUp(self):
        self.preloader = b"PL" * (donor_ota.PRELOADER_SIZE // 2)
        self.tee1 = b"AT" * (donor_ota.ATF_SIZE // 2) + b"\x00" * 8192
        self.atf = self.tee1[:donor_ota.ATF_SIZE]
        self.pl_sha = hashlib.sha256(self.preloader).hexdigest()
        self.atf_sha = hashlib.sha256(self.atf).hexdigest()

    def test_extract_from_local_zip_ota_xz_and_bz2(self):
        payload = _build_crau([
            ("brhgptpl_0", self.preloader, 8),  # REPLACE_XZ
            ("tee1", self.tee1, 1),             # REPLACE_BZ
        ])
        ota_bytes = _build_ota_zip(payload)
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(donor_ota, "PRELOADER_SHA", self.pl_sha), \
                patch.object(donor_ota, "ATF_SHA", self.atf_sha):
            ota_path = Path(folder) / "ns6548.bin"
            ota_path.write_bytes(ota_bytes)
            pl, atf = donor_ota.extract_from_ota(ota_path)
            self.assertEqual(pl, self.preloader)
            self.assertEqual(atf, self.atf)

    def test_download_donor_via_http_range_and_cache_reuse(self):
        payload = _build_crau([
            ("brhgptpl_0", self.preloader, 0),
            ("tee1", self.tee1, 8),
        ])
        ota_bytes = _build_ota_zip(payload)
        requests_made = []

        class FakeResp:
            status = 206

            def __init__(self, chunk):
                self._chunk = chunk

            def read(self):
                return self._chunk

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        def fake_urlopen(req, timeout=30):
            rng = req.headers["Range"]
            assert rng.startswith("bytes=")
            start, end = [int(x) for x in rng[6:].split("-")]
            requests_made.append((start, end))
            return FakeResp(ota_bytes[start:end + 1])

        with tempfile.TemporaryDirectory() as folder, \
                patch.object(donor_ota, "PRELOADER_SHA", self.pl_sha), \
                patch.object(donor_ota, "ATF_SHA", self.atf_sha), \
                patch.object(donor_ota.urllib.request, "urlopen", side_effect=fake_urlopen):
            cache = Path(folder) / "donor-cache"
            pl, atf = donor_ota.load_donor_pair(download=True, cache_dir=cache)
            self.assertEqual(pl, self.preloader)
            self.assertEqual(atf, self.atf)
            self.assertGreaterEqual(len(requests_made), 3)
            # Second load must hit local cache with zero additional HTTP calls.
            count_before = len(requests_made)
            pl2, atf2 = donor_ota.load_donor_pair(download=False, cache_dir=cache)
            self.assertEqual((pl2, atf2), (self.preloader, self.atf))
            self.assertEqual(len(requests_made), count_before)

    def test_rejects_tampered_donor_hash(self):
        payload = _build_crau([
            ("brhgptpl_0", self.preloader, 0),
            ("tee1", self.tee1, 0),
        ])
        with tempfile.TemporaryDirectory() as folder:
            ota_path = Path(folder) / "bad.bin"
            ota_path.write_bytes(_build_ota_zip(payload))
            with self.assertRaisesRegex(ValueError, "donor preloader mismatch"):
                donor_ota.extract_from_ota(ota_path)

    def test_missing_donor_without_flags_reports_actionable_error(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.dict("os.environ", {}, clear=False):
            os.environ.pop("CRUMPET_DONOR_DIR", None)
            with self.assertRaisesRegex(FileNotFoundError, "--download-donor"):
                donor_ota.load_donor_pair(cache_dir=Path(folder) / "empty")


if __name__ == "__main__":
    unittest.main()
