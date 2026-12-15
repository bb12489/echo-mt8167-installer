"""Tests for the mini-Linux RAM recovery builder, OTA kernel fetch, and OEM-free packager."""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "recovery"))

import build_crumpet_fastboot as fb
import build_initramfs as bi
import donor_ota
import package_release as pr


def _fake_elf(tag: bytes) -> bytes:
    return b"\x7fELF\x01\x01\x01\x00" + tag.ljust(56, b"\0")


class MiniRecoveryTests(unittest.TestCase):
    def test_build_initramfs_is_deterministic_and_normalizes_lf(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in bi.REQUIRED_ARM_BINARIES:
                (bin_dir / name).write_bytes(_fake_elf(name.encode()))
            out1 = root / "rd1.cpio.gz"
            out2 = root / "rd2.cpio.gz"
            m1 = bi.build_initramfs(bin_dir, out1)
            m2 = bi.build_initramfs(bin_dir, out2)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(m1["sha256"], m2["sha256"])

            raw = gzip.decompress(out1.read_bytes())
            entries = {name: raw[off:off + sz] for name, off, sz in fb.cpio_entries(raw)}
            self.assertIn("init", entries)
            self.assertNotIn(b"\r\n", entries["init"])
            self.assertIn("sbin/busybox", entries)
            self.assertIn("sbin/getprop", entries)
            self.assertIn("sbin/crumpet-mount.sh", entries)
            self.assertIn("sbin/crumpet-storage.sh", entries)
            for name in bi.REQUIRED_ARM_BINARIES:
                self.assertIn(f"sbin/{name}", entries)
                self.assertTrue(entries[f"sbin/{name}"].startswith(b"\x7fELF"))

    def test_package_release_is_oem_free_and_pins_helper_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in bi.REQUIRED_ARM_BINARIES:
                (bin_dir / name).write_bytes(_fake_elf(name.encode()))
            initramfs = root / "crumpet-initramfs.cpio.gz"
            bi.build_initramfs(bin_dir, initramfs)
            dist = root / "dist"
            zip_path = pr.package_release(initramfs, dist)
            self.assertTrue(zip_path.is_file())
            self.assertTrue(zip_path.with_suffix(".zip.sha256").is_file())
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("assets/recovery/crumpet-initramfs.cpio.gz", names)
                self.assertIn("recovery-tools.json", names)
                self.assertIn("assets/rollback/tools.json", names)
                self.assertIn("Install-Crumpet.ps1", names)
                self.assertIn("install-crumpet.sh", names)
                self.assertIn("tools/doebrite_bootchain.py", names)
                self.assertIn("tools/doebrite_stage2.S", names)
                self.assertNotIn("crumpet-recovery.bin", names)
                rec_tools = json.loads(zf.read("recovery-tools.json"))
                self.assertEqual(
                    rec_tools["crumpet-bootchain_sha256"],
                    hashlib.sha256(_fake_elf(b"crumpet-bootchain")).hexdigest(),
                )

    def test_extract_kernel_from_boot_strips_mtk_header_and_verifies_hash(self):
        fake_kernel = bytearray(0x120000)
        fake_kernel[0x24:0x28] = bytes.fromhex("18286f01")
        fake_kernel_bytes = bytes(fake_kernel)
        fake_sha = hashlib.sha256(fake_kernel_bytes).hexdigest()

        mtk_hdr = struct.pack("<II", 0x58881688, len(fake_kernel_bytes)) + b"KERNEL\0".ljust(0x1F8, b"\xff")
        boot = bytearray(0x800 + len(mtk_hdr) + len(fake_kernel_bytes))
        boot[:8] = b"ANDROID!"
        struct.pack_into("<I", boot, 8, len(mtk_hdr) + len(fake_kernel_bytes))
        struct.pack_into("<I", boot, 36, 0x800)
        boot[0x800:0x800 + len(mtk_hdr)] = mtk_hdr
        boot[0x800 + len(mtk_hdr):] = fake_kernel_bytes

        with patch.object(donor_ota, "KERNEL_SIZE", len(fake_kernel_bytes)), \
                patch.object(donor_ota, "KERNEL_SHA", fake_sha):
            extracted = donor_ota.extract_kernel_from_boot(bytes(boot))
            self.assertEqual(extracted, fake_kernel_bytes)
            tampered = bytearray(boot)
            tampered[-1] ^= 1
            with self.assertRaises(ValueError):
                donor_ota.extract_kernel_from_boot(bytes(tampered))

    def test_fastboot_builder_supports_ns6548_kernel_geometry(self):
        # Build a minimal valid FDT with /chosen/bootargs and /memory
        strings = b"bootargs\0"
        prop = struct.pack(">III", 3, 5, 0) + b"init\0\0\0\0"
        struct_blk = (
            struct.pack(">I", 1) + b"\0\0\0\0"
            + struct.pack(">I", 1) + b"chosen\0\0"
            + prop
            + struct.pack(">II", 2, 2)
            + struct.pack(">I", 9)
        )
        hdr_size = 40
        off_struct = hdr_size
        off_strings = off_struct + len(struct_blk)
        totalsize = off_strings + len(strings)
        fdt = (
            struct.pack(">IIIIIIIIII", 0xD00DFEED, totalsize, off_struct, off_strings, hdr_size, 17, 16, 0, len(strings), len(struct_blk))
            + struct_blk + strings
        )
        ns6548_len = donor_ota.KERNEL_SIZE  # 0x64d467 (larger than legacy 0x5e5f3f)
        kernel = bytearray(ns6548_len)
        kernel[0x24:0x28] = bytes.fromhex("18286f01")
        ramdisk = fb.minimal_ramdisk()

        bundle, manifest = fb.build(bytes(kernel), fdt, ramdisk, "b", stage="minimal")
        self.assertEqual(manifest["kernel_actual"], hex(ns6548_len))
        self.assertEqual(manifest["kernel_size"], hex(ns6548_len + 0x200))
        self.assertLess(int(manifest["dummy_ramdisk_offset"], 16) + int(manifest["dummy_ramdisk_size"], 16), fb.STAGE_OFF)
        self.assertEqual(bundle[:8], b"ANDROID!")


if __name__ == "__main__":
    unittest.main()
