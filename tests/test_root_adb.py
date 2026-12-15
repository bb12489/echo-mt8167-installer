"""Offline tests for pure-Python sepolicy patching and FireOS Root-ADB boot builder."""
from __future__ import annotations

import gzip
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import build_crumpet_fastboot as boot_util
import patch_fireos_root_adb as root_adb
import sepolicy_patch


def _pack_ebitmap(bits: set[int]) -> bytes:
    if not bits:
        return struct.pack("<3I", 64, 0, 0)
    high = ((max(bits) // 64) + 1) * 64
    chunks = {}
    for b in bits:
        sb = (b // 64) * 64
        chunks[sb] = chunks.get(sb, 0) | (1 << (b - sb))
    out = bytearray(struct.pack("<3I", 64, high, len(chunks)))
    for sb in sorted(chunks):
        out += struct.pack("<IQ", sb, chunks[sb])
    return bytes(out)


def _pack_context(user: int, role: int, typ: int) -> bytes:
    # MLS range: items=1, low_sens=1, empty cat bitmap
    return struct.pack("<3I", user, role, typ) + struct.pack("<2I", 1, 1) + _pack_ebitmap(set())


def _make_synthetic_sepolicy(*, su_permissive: bool = True, existing_avtab: bool = True, include_ramfs: bool = False) -> bytes:
    out = bytearray()
    out += struct.pack("<2I", sepolicy_patch.SELINUX_MAGIC, 8) + b"SE Linux"
    out += struct.pack("<4I", 30, 1, 8, 7)
    out += _pack_ebitmap(set())  # policycaps
    out += _pack_ebitmap({2} if su_permissive else set())  # permissive_map (su=2)

    # 0: commons (0)
    out += struct.pack("<2I", 0, 0)
    # 1: classes (1: process=1 with transition=3)
    out += struct.pack("<2I", 1, 1)
    out += struct.pack("<6I", 7, 0, 1, 1, 1, 0) + b"process"
    out += struct.pack("<2I", 10, 3) + b"transition"
    out += struct.pack("<5I", 0, 0, 0, 0, 0)  # nvalid, defaults (vers>=28)
    # 2: roles (0)
    out += struct.pack("<2I", 0, 0)
    # 3: types (init=1, su=2)
    out += struct.pack("<2I", 2, 2)
    out += struct.pack("<4I", 4, 1, 1, 0) + b"init"
    out += struct.pack("<4I", 2, 2, 1, 0) + b"su"
    # 4: users, 5: bools, 6: levels, 7: cats
    for _ in range(4):
        out += struct.pack("<2I", 0, 0)

    # te_avtab
    if existing_avtab:
        out += struct.pack("<I", 1)
        out += struct.pack("<HHHHI", 1, 2, 1, sepolicy_patch.AVTAB_ALLOWED, 0x10)
    else:
        out += struct.pack("<I", 0)

    # cond_list, role_trans, role_allow, filename_trans
    out += struct.pack("<4I", 0, 0, 0, 0)
    # 7 ocontexts (empty)
    out += struct.pack("<7I", 0, 0, 0, 0, 0, 0, 0)

    # genfs
    genfs_entries = [("proc", 1), ("rootfs", 2)]
    if include_ramfs:
        genfs_entries.insert(1, ("ramfs", 2))
    out += struct.pack("<I", len(genfs_entries))
    for fs, typ in genfs_entries:
        fb = fs.encode("ascii")
        out += struct.pack("<I", len(fb)) + fb + struct.pack("<I", 1)
        out += struct.pack("<I", 1) + b"/" + struct.pack("<I", 0) + _pack_context(1, 1, typ)

    # trailing range_trans + type_attr_map sentinel
    out += b"\x00" * 16
    return bytes(out)


def _extract_ramdisk(image: bytes) -> bytes:
    ks, _, rs, _, _, _, _, page = struct.unpack_from("<8I", image, 8)
    align = lambda n: ((n + page - 1) // page) * page
    off = page + align(ks)
    return image[off:off + rs]


def _make_synthetic_boot(kernel_body: bytes) -> bytes:
    page = 2048
    mtk = bytearray(512)
    struct.pack_into("<2I", mtk, 0, 0x58881688, len(kernel_body))
    mtk[8:14] = b"KERNEL"
    ksec = bytes(mtk) + kernel_body
    ramdisk = gzip.compress(boot_util.newc_record("TRAILER!!!", b"", 0), mtime=0)
    align = lambda n: ((n + page - 1) // page) * page
    hdr = bytearray(page)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<10I", hdr, 8, len(ksec), 0x40008000, len(ramdisk), 0x44000000, 0, 0, 0x4E000000, page, 0, 0)
    img = hdr + ksec.ljust(align(len(ksec)), b"\0") + ramdisk.ljust(align(len(ramdisk)), b"\0")
    img[576:608] = boot_util.android_id(img) + bytes(12)
    return bytes(img)


class TestSepolicyPatch(unittest.TestCase):
    def test_patches_existing_avtab_and_inserts_ramfs_sorted(self):
        raw = _make_synthetic_sepolicy(existing_avtab=True)
        patched = sepolicy_patch.patch_sepolicy(raw)
        self.assertGreater(len(patched), len(raw))
        # Patching again must fail because ramfs is now present
        with self.assertRaisesRegex(ValueError, "already defines genfscon ramfs"):
            sepolicy_patch.patch_sepolicy(patched)

    def test_inserts_new_avtab_entry_when_missing(self):
        raw = _make_synthetic_sepolicy(existing_avtab=False)
        patched = sepolicy_patch.patch_sepolicy(raw)
        # +12 bytes for avtab entry + genfscon ramfs record
        self.assertGreater(len(patched), len(raw) + 12)

    def test_rejects_non_permissive_su(self):
        raw = _make_synthetic_sepolicy(su_permissive=False)
        with self.assertRaisesRegex(ValueError, "su domain is not permissive"):
            sepolicy_patch.patch_sepolicy(raw)


class TestRootAdbBuilder(unittest.TestCase):
    def setUp(self):
        self.fake_pub = ("QAAA" + "A" * 696 + " user@host\n").encode("ascii")

    def test_real_assets_integrity(self):
        manifest, shim, busybox = root_adb.load_assets()
        self.assertEqual(len(shim), 1266)
        self.assertEqual(busybox[:4], b"\x7fELF")
        self.assertGreaterEqual(len(manifest["adbd_patches"]), 1)

    def test_build_usb_wlan_and_idempotent_repatch(self):
        with tempfile.TemporaryDirectory() as td:
            assets = Path(td) / "assets"
            assets.mkdir()
            shim = (ROOT / "assets/root-adb/slot-entry.bin").read_bytes()
            busybox = (ROOT / "assets/root-adb/busybox").read_bytes()
            (assets / "slot-entry.bin").write_bytes(shim)
            (assets / "busybox").write_bytes(busybox)

            fake_adbd = bytearray(2048)
            fake_adbd[0x596:0x59A] = bytes.fromhex("19f02dfb")
            patched_expected = bytearray(fake_adbd)
            patched_expected[0x596:0x59A] = bytes.fromhex("012000bf")
            (assets / "manifest.json").write_text(json.dumps({
                "slot_entry_sha256": root_adb.sha(shim),
                "busybox_sha256": root_adb.sha(busybox),
                "adbd_patches": [{
                    "name": "test-adbd",
                    "source_sha256": root_adb.sha(bytes(fake_adbd)),
                    "offset": 0x596,
                    "expected_hex": "19f02dfb",
                    "replacement_hex": "012000bf",
                    "patched_sha256": root_adb.sha(bytes(patched_expected)),
                }],
            }))

            src_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 64)
            sys_files = {
                "sbin/adbd": bytes(fake_adbd),
                "init.rc": b"import /init.aosp.rc\n",
                "sepolicy": _make_synthetic_sepolicy(),
                "init.usb.rc": b"on boot\n",
                "init.mt8167.usb.rc": b"on boot\n",
            }

            boot_wlan, report_wlan = root_adb.build_root_adb_boot_image(
                src_boot, sys_files, self.fake_pub, enable_wlan=True, assets_dir=assets
            )
            self.assertFalse(report_wlan["already_shimmed_source"])
            self.assertTrue(report_wlan["enable_wlan"])
            self.assertIn("WLAN tcp/5555", report_wlan["root_adb_transport"])
            raw_cpio = gzip.decompress(_extract_ramdisk(boot_wlan))
            entries = {n: raw_cpio[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio)}
            self.assertIn(b"setprop service.adb.tcp.port 5555", entries["root-adb/init.root-adb.rc"])
            self.assertEqual(entries["root-adb/host-adb.pub"], self.fake_pub)
            self.assertEqual(entries["root-adb/adbd-root"], bytes(patched_expected))

            # Re-patching an already-shimmed boot image strips the shim cleanly (same original_zimage_sha256!)
            boot_usb, report_usb = root_adb.build_root_adb_boot_image(
                boot_wlan, sys_files, self.fake_pub, enable_wlan=False, assets_dir=assets
            )
            self.assertTrue(report_usb["already_shimmed_source"])
            self.assertEqual(report_usb["original_zimage_sha256"], report_wlan["original_zimage_sha256"])
            raw_cpio2 = gzip.decompress(_extract_ramdisk(boot_usb))
            entries2 = {n: raw_cpio2[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio2)}
            self.assertIn(b"setprop service.adb.tcp.port -1", entries2["root-adb/init.root-adb.rc"])

    def test_select_target_slot_scenarios(self):
        same_a = {"supported": True, "fingerprint": "NS6575/8349N", "hashes": {"a": "1"}}
        same_b = {"supported": True, "fingerprint": "NS6575/8349N", "hashes": {"a": "1"}}
        old_a = {"supported": True, "fingerprint": "NS6568/1111N", "hashes": {"a": "0"}}
        echo_a = {"supported": False, "fingerprint": None, "error": "unsupported"}

        # Both slots identical Stock FireOS -> switch to inactive slot
        t, sw, _ = root_adb.select_target_slot("b", {"a": same_a, "b": same_b})
        self.assertEqual((t, sw), ("a", True))

        # Active Stock FireOS, inactive different (EchoMuse) -> patch active in place
        t, sw, _ = root_adb.select_target_slot("b", {"a": echo_a, "b": same_b})
        self.assertEqual((t, sw), ("b", False))

        # Active Stock FireOS newer, inactive older -> patch active in place
        t, sw, _ = root_adb.select_target_slot("b", {"a": old_a, "b": same_b})
        self.assertEqual((t, sw), ("b", False))

        # Active EchoMuse, inactive Stock FireOS -> patch inactive and switch
        t, sw, _ = root_adb.select_target_slot("a", {"a": echo_a, "b": same_b})
        self.assertEqual((t, sw), ("b", True))

        # Neither supported -> raise
        with self.assertRaises(ValueError):
            root_adb.select_target_slot("a", {"a": echo_a, "b": echo_a})

    def test_rejects_private_key(self):
        with self.assertRaisesRegex(ValueError, "private key"):
            root_adb.validate_adb_public_key(b"-----BEGIN PRIVATE KEY-----")


    def test_shares_device_lock_with_install_transaction(self):
        import install_transaction
        self.assertEqual(root_adb.LOCK, install_transaction.LOCK)

    def test_best_effort_event_survives_disk_full_oserror(self):
        with tempfile.TemporaryDirectory() as td:
            # Passing a directory path as log_path triggers OSError (IsADirectoryError/PermissionError)
            root_adb._best_effort_event(Path(td), "write-failed", error="simulated")

if __name__ == "__main__":
    unittest.main()
