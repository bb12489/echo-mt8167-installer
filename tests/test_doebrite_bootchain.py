"""Offline tests for Doebrite Chain-B GPT patching, LK checks and boot containers."""
from __future__ import annotations

import gzip
import hashlib
import struct
import sys
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import backup_device
import build_crumpet_fastboot as fastboot
import doebrite_bootchain as dbc


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def make_stock_boot0(shared=False):
    image = bytearray(dbc.BOOT0_SIZE)
    header = b"BOOTLOADER!\x00V006" + bytes(range(256)) * 32
    image[:0x2000] = header[:0x2000]
    image[0x3000:0x3008] = b"EFI PART"
    struct.pack_into("<III", image, 0x3008, 0x10000, 92, 0)
    struct.pack_into("<QQQQ", image, 0x3018, 0, 0, 0, 0)
    image[0x3038:0x3048] = b"DISK-GUID-123456"
    struct.pack_into("<QIII", image, 0x3048, 2, 32, 128, 0)
    ranges = dict(dbc.EXPECTED_PARTITIONS)
    ranges["boot_a"] = (dbc.BOOT_A_START_LBA, dbc.BOOT_A_STOCK_END_LBA)
    if shared:
        ranges["boot_a"] = (dbc.BOOT_A_START_LBA, dbc.BOOT_A_64M_END_LBA)
        ranges["boot_b"] = (dbc.BOOT_A_START_LBA, dbc.BOOT_A_64M_END_LBA)
    else:
        ranges["boot_b"] = (dbc.BOOT_B_START_LBA, dbc.BOOT_B_STOCK_END_LBA)
    names = list(dbc.EXPECTED_PARTITIONS)[:13] + ["boot_a", "boot_b"] + \
        ["tee2", "persist", "userdata"]
    # Keep a deterministic entry order, distinct type/GUID values per partition.
    for idx, name in enumerate(dbc.EXPECTED_PARTITIONS):
        pass
    ordered = [
        "brhgptpl_0", "reserve0", "lk_a", "lk_b", "brhgptpl_1", "reserve1",
        "idme_nand", "brhgptpl_2", "reserve2", "misc", "brhgptpl_3", "reserve3",
        "tee1", "boot_a", "tee2", "boot_b", "persist", "userdata",
    ]
    for idx, name in enumerate(ordered):
        off = 0x4000 + idx * 128
        image[off:off + 16] = bytes([0x11, 0x22, idx]) * 5 + b"\x33"
        image[off + 16:off + 32] = hashlib.sha256(name.encode()).digest()[:16]
        first, last = ranges[name]
        struct.pack_into("<QQ", image, off + 32, first, last)
        encoded = name.encode("utf-16le")
        image[off + 56:off + 56 + len(encoded)] = encoded
    update_crc(image)
    image[0x8000:] = bytes((i * 7 + 3) & 0xFF for i in range(dbc.BOOT0_SIZE - 0x8000))
    return bytes(image)


def update_crc(image):
    entries_start = 0x4000
    count, stride = 32, 128
    struct.pack_into("<I", image, 0x3058, zlib.crc32(bytes(image[entries_start:entries_start + count * stride])) & 0xFFFFFFFF)
    header_size = _u32(image, 0x300C)
    struct.pack_into("<I", image, 0x3010, 0)
    struct.pack_into("<I", image, 0x3010,
                     zlib.crc32(bytes(image[0x3000:0x3000 + header_size])) & 0xFFFFFFFF)


def make_fdt(bootargs=b"old bootargs\0", embedded_magic=False):
    strings = b"compatible\0model\0bootargs\0echomuse,lk-device-data\0"

    def prop(name, value):
        nameoff = strings.index(name.encode() + b"\0")
        padded = value + bytes((-len(value)) % 4)
        return struct.pack(">III", 3, len(value), nameoff) + padded

    block = bytearray()
    block += struct.pack(">I", 1) + b"\0\0\0\0"
    block += prop("compatible", b"amzn,doebrite-pvt\0amzn,doebrite\0")
    block += prop("model", b"Amazon Doebrite Dvt\0")
    block += struct.pack(">I", 1) + b"chosen\0\0"
    block += prop("bootargs", bootargs)
    if embedded_magic:
        block += prop("echomuse,lk-device-data", bytes.fromhex("d00dfeed") + b"opaque-data")
    block += struct.pack(">I", 2)
    block += struct.pack(">I", 2)
    block += struct.pack(">I", 9)
    header_size = 40
    off_struct = header_size
    off_strings = off_struct + len(block)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings,
                         header_size, 17, 16, 0, len(strings), len(block))
    return header + bytes(block) + strings


def make_boot_image(kernel=None, ramdisk=None, cmdline=None):
    page = 2048
    if kernel is None:
        kernel = bytearray(0x900)
        kernel[0x24:0x28] = bytes.fromhex("18286f01")
        dtb = make_fdt(embedded_magic=True)
        kernel[0x300:0x300 + len(dtb)] = dtb
        kernel = bytes(kernel)
    if ramdisk is None:
        cpio = fastboot.newc_record("init", b"#!/bin/sh\n", 0o100755)
        cpio += fastboot.newc_record("TRAILER!!!", b"", 0)
        ramdisk = gzip.compress(cpio, 9, mtime=0)
    if cmdline is None:
        cmdline = b"bootopt=64S3,32N2,32N2 lowmemorykiller.minfree=1 buildvariant=user\0"
    mtk = bytearray(512)
    struct.pack_into("<II", mtk, 0, 0x58881688, len(kernel))
    mtk[8:14] = b"KERNEL"
    ksec = bytes(mtk) + kernel
    align = lambda n: ((n + page - 1) // page) * page
    header = bytearray(page)
    header[:8] = b"ANDROID!"
    struct.pack_into("<8I", header, 8, len(ksec), 0x40008000, len(ramdisk), 0x44000000,
                     0, 0x40F00000, 0x4E000000, page)
    struct.pack_into("<II", header, 40, 0, 0x0E0411A3)
    header[64:64 + len(cmdline)] = cmdline
    image = bytearray(header) + ksec.ljust(align(len(ksec)), b"\0") + ramdisk.ljust(align(len(ramdisk)), b"\0")
    image[576:608] = fastboot.android_id(bytes(image)) + bytes(12)
    return bytes(image)


def make_synthetic_lk(body_size=0x1800):
    body = bytes((i * 13 + 7) & 0xFF for i in range(body_size))
    header = bytearray(0x200)
    struct.pack_into("<II", header, 0, dbc.LK_MAGIC, body_size)
    return bytes(header) + body + bytes(0x180000 - 0x200 - body_size)


class GptTests(unittest.TestCase):
    def test_stock_gpt_is_recognized_and_patch_is_surgical(self):
        stock = make_stock_boot0()
        parsed = dbc.validate_boot0(stock)
        self.assertFalse(dbc.is_gpt_64m(stock))
        patched = dbc.patch_gpt_64m(stock)
        self.assertTrue(dbc.is_gpt_64m(patched))
        self.assertEqual(dbc.validate_boot0(patched)["partitions"]["boot_a"], (0x1300, 0x52FF))
        self.assertEqual(dbc.validate_boot0(patched)["partitions"]["boot_b"], (0x2740, 0x673F))
        self.assertEqual(patched[:0x2000], stock[:0x2000])
        self.assertEqual(patched[0x8000:], stock[0x8000:])
        self.assertEqual(dbc.validate_boot0(patched)["disk_guid"], parsed["disk_guid"])
        self.assertEqual(dbc.validate_boot0(patched)["guids"], parsed["guids"])
        # Idempotent second patch.
        self.assertEqual(dbc.patch_gpt_64m(patched), patched)

    def test_shared_runtime_gpt_is_normalized_to_independent_slots(self):
        shared = make_stock_boot0(shared=True)
        parsed = dbc.validate_boot0(shared)
        self.assertFalse(dbc.is_gpt_64m(shared))
        patched = dbc.patch_gpt_64m(shared)
        self.assertTrue(dbc.is_gpt_64m(patched))
        self.assertEqual(dbc.validate_boot0(patched)["partitions"]["boot_b"], (0x2740, 0x673F))
        self.assertEqual(dbc.validate_boot0(patched)["guids"], parsed["guids"])

    def test_corrupt_crc_and_wrong_ranges_are_rejected(self):
        stock = bytearray(make_stock_boot0())
        bad = bytearray(stock)
        bad[0x3038] ^= 1
        with self.assertRaisesRegex(ValueError, "CRC32"):
            dbc.validate_boot0(bytes(bad))
        bad = bytearray(stock)
        struct.pack_into("<Q", bad, 0x4000 + 13 * 128 + 32 + 8, 0x9999)
        update_crc(bad)
        with self.assertRaisesRegex(ValueError, "boot_a end LBA"):
            dbc.validate_boot0(bytes(bad))
        with self.assertRaises(ValueError):
            dbc.patch_gpt_64m(stock[:0x3FFFF])


class LkTests(unittest.TestCase):
    def test_qualified_lk_constants_and_region_extraction(self):
        self.assertEqual(dbc.LK_DSIZE, 233532)
        self.assertEqual(dbc.LK_BODY_SHA256,
                         "0a78a3b4cdf525bdd7cf9b3cd0bb73a9a594d32ce89e8938702969c43e04142c")
        lk = make_synthetic_lk()
        body = lk[0x200:0x200 + 0x1800]
        with patch.object(dbc, "LK_DSIZE", len(body)), \
                patch.object(dbc, "LK_BODY_SHA256", hashlib.sha256(body).hexdigest()):
            self.assertEqual(dbc.validate_lk(lk), body)
            region = dbc.lk_restore_region(lk)
            self.assertEqual(region, lk[0x200:0x200 + dbc.LK_REGION_SIZE])
            self.assertEqual(len(region), dbc.LK_REGION_SIZE)
            bad = bytearray(lk)
            bad[0] ^= 1
            with self.assertRaisesRegex(ValueError, "magic"):
                dbc.validate_lk(bytes(bad))
            bad = bytearray(lk)
            struct.pack_into("<I", bad, 4, 1234)
            with self.assertRaisesRegex(ValueError, "body size"):
                dbc.validate_lk(bytes(bad))
            bad = bytearray(lk)
            bad[0x200 + 0x100] ^= 1
            with self.assertRaisesRegex(ValueError, "qualified Doebrite LK"):
                dbc.validate_lk(bytes(bad))


class Stage2AndContainerTests(unittest.TestCase):
    def setUp(self):
        try:
            import keystone  # noqa: F401
        except ImportError:
            self.skipTest("keystone not installed")
        self.lk = make_synthetic_lk()
        self.lk_body = self.lk[0x200:0x200 + 0x1800]
        self.lk_patch = patch.multiple(
            dbc, LK_DSIZE=len(self.lk_body),
            LK_BODY_SHA256=hashlib.sha256(self.lk_body).hexdigest(),
        )
        self.lk_patch.start()
        self.addCleanup(self.lk_patch.stop)

    def test_stage2_assembly_literals_and_error_return(self):
        pay_len, klen, ram_len, stg = 0x123456, 0x23456, 0x5678, 0x45603000
        blob = dbc._assemble_stage2(pay_len, klen, ram_len, stg)
        self.assertLessEqual(len(blob), dbc.NAME_OFFSET - dbc.STAGE2_OFFSET)
        self.assertIn(b"M3OK\r\n", blob)
        self.assertIn(b"M3E%d\r\n", blob)
        self.assertIn(b"\x00\x20\x10\xbd", blob)  # error path: movs r0,#0; pop {r4,pc}
        self.assertIn(b"\x01\x20\x10\xbd", blob)  # success path: movs r0,#1; pop {r4,pc}
        try:
            from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
        except ImportError:
            return
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        insns = list(md.disasm(blob, dbc.STAGE2_VA))
        expected_bls = {dbc.NAND_READ, dbc.PRINTF}
        for ins in insns:
            if ins.mnemonic == "bl":
                self.assertIn(int(ins.op_str.lstrip("#"), 0), expected_bls)
        end = max(i.address for i in insns if i.mnemonic == "pop") + 2
        literals = []
        for ins in insns:
            if ins.address >= end:
                break
            if ins.mnemonic == "ldr" and "[pc" in ins.op_str:
                imm = int(ins.op_str.split("#")[1].rstrip("]"), 0)
                lit = ((ins.address + 4) & ~3) + imm
                literals.append(struct.unpack_from("<I", blob, lit - dbc.STAGE2_VA)[0])
        self.assertEqual(len(literals), 13)
        expected = [dbc.STAGING, pay_len, dbc.NAME_VA, dbc.Q,
                    dbc.G2_SLOT, klen, ram_len,
                    dbc.G1_SLOT, ram_len,
                    dbc.G3_SLOT, stg]
        self.assertEqual(literals[:11], expected)
        for address in literals[11:]:
            self.assertTrue(dbc.STAGE2_VA <= address < dbc.STAGE2_VA + len(blob))

    def test_wrap_boot_image_a_and_b_dual_slot_isolation(self):
        boot_img = make_boot_image()
        image_a, manifest_a = dbc.wrap_boot_image(boot_img, self.lk, "a")
        image_b, manifest_b = dbc.wrap_boot_image(boot_img, self.lk, "b")
        self.assertEqual(len(image_a), dbc.BOOT_SLOT_PHYSICAL_SIZE)
        self.assertEqual(len(image_b), dbc.BOOT_SLOT_PHYSICAL_SIZE)
        for image, manifest, slot in ((image_a, manifest_a, "a"), (image_b, manifest_b, "b")):
            self.assertEqual(image[:8], b"ANDROID!")
            self.assertEqual(_u32(image, 8), dbc.KERNEL_SIZE)
            self.assertEqual(_u32(image, 0x0C), dbc.KERNEL_ADDR)
            self.assertEqual(_u32(image, 0x10), 0)
            self.assertEqual(_u32(image, 0x14), dbc.RAMDISK_ADDR)
            self.assertEqual(_u32(image, 0x20), dbc.TAG_ADDR)
            self.assertEqual(_u32(image, 0x24), dbc.PAGE_SIZE)
            cmdline = image[64:64 + 512].split(b"\0", 1)[0]
            self.assertTrue(cmdline.startswith(b"bootopt=64S3,32N2,32N2 initrd=0x"))
            self.assertIn(f"androidboot.slot_suffix=_{slot}".encode(), cmdline)
            self.assertEqual(cmdline.count(b"bootopt="), 1)
            self.assertEqual(cmdline.count(b"initrd="), 1)
            # LK restore region from device bytes, hook only overwrites 4 bytes.
            region = self.lk[0x200:0x200 + dbc.LK_REGION_SIZE]
            self.assertEqual(image[dbc.LK_IMAGE_OFFSET:dbc.LK_IMAGE_OFFSET + 0xF58],
                             region[:0xF58])
            self.assertEqual(image[dbc.LK_IMAGE_OFFSET + 0xF5C:dbc.LK_IMAGE_OFFSET + dbc.LK_REGION_SIZE],
                             region[0xF5C:])
            self.assertEqual(image[dbc.HOOK_OFFSET:dbc.HOOK_OFFSET + 4],
                             bytes.fromhex(manifest["hook_hex"]))
            self.assertEqual(manifest["hook_hex"], "6cf79ebe")
            self.assertEqual(image[dbc.NAME_OFFSET:dbc.NAME_OFFSET + 8],
                             (f"boot_{slot}\0").encode("ascii").ljust(8, b"\0"))
            self.assertLessEqual(dbc.PAYLOAD_OFFSET + manifest["payload_bytes"],
                                 dbc.BOOT_SLOT_PHYSICAL_SIZE)
            payload = image[dbc.PAYLOAD_OFFSET:dbc.PAYLOAD_OFFSET + manifest["payload_bytes"]]
            self.assertEqual(hashlib.sha256(payload[:manifest["kernel_bytes"]]).hexdigest(),
                             manifest["kernel_sha256"])
            kdtb_off = int(manifest["kernel_dtb_offset"], 16)
            ram_off = int(manifest["ramdisk_offset"], 16)
            dtb_len = struct.unpack_from(">I", payload, kdtb_off + 4)[0]
            dtb = payload[kdtb_off:kdtb_off + dtb_len]
            self.assertEqual(dtb[:4], bytes.fromhex("d00dfeed"))
            self.assertNotIn(bytes.fromhex("d00dfeed"), dtb[4:])
            nodes = fastboot.fdt_properties(dtb)
            self.assertEqual(nodes["/chosen"]["bootargs"], cmdline + b"\0")
            self.assertEqual(nodes["/"]["model"], b"Amazon Doebrite Dvt\0")
            self.assertEqual(hashlib.sha256(payload[ram_off:]).hexdigest(),
                             manifest["ramdisk_sha256"])
            self.assertEqual(manifest["payload_bytes"], ram_off + manifest["ramdisk_bytes"])
            expected_ram_off = (manifest["kernel_dtb_bytes"] + 0xFFF) & ~0xFFF
            self.assertEqual(int(manifest["staging_ramdisk"], 16), dbc.STAGING + expected_ram_off)
            self.assertIn(f"initrd={dbc.STAGING + expected_ram_off:#x},{manifest['ramdisk_bytes']:#x}".encode(), cmdline)
        # Dual-slot containers differ in the GPT name and slot-suffix cmdline; kernel/ramdisk are identical.
        self.assertEqual(manifest_a["kernel_sha256"], manifest_b["kernel_sha256"])
        self.assertEqual(manifest_a["ramdisk_sha256"], manifest_b["ramdisk_sha256"])
        self.assertEqual(manifest_a["payload_bytes"], manifest_b["payload_bytes"])
        self.assertNotEqual(image_a[dbc.NAME_OFFSET:dbc.NAME_OFFSET + 8],
                            image_b[dbc.NAME_OFFSET:dbc.NAME_OFFSET + 8])

    def test_invalid_boot_geometry_and_payload_overflow_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "ANDROID!"):
            dbc.parse_boot_image(b"not a boot image")
        with self.assertRaisesRegex(ValueError, "Exceeds|exceeds"):
            with patch.multiple(dbc, PAYLOAD_OFFSET=0xF3F000, Q=0xF3F000):
                dbc.wrap_boot_image(make_boot_image(), self.lk, "a")

    def test_activate_slot_stable_writes_success_bits(self):
        state = {"a": 0x8F, "b": 0x8E, "active": "a"}
        calls = []

        def shell(command):
            calls.append(command)
            if "bcb-activate" in command:
                target = command.split()[-1]
                other = "b" if target == "a" else "a"
                state[target] = 0x7F
                if state[other] & 0x0F == 15:
                    state[other] = (state[other] & 0xF0) | 14
                state["active"] = target
            elif "bcb-success" in command:
                slot = command.split()[-1]
                state[slot] = (state[slot] & 0x0F) | 0x80
            elif "bcb-status" in command:
                return f"record_block=1 slot_a={state['a']:02x} slot_b={state['b']:02x}"
            elif "active-slot" in command:
                return state["active"]
            return "ok"

        dbc.activate_slot_stable(shell, "/tmp/helper", "/dev/mtd/mtd9", "b")
        self.assertIn("/tmp/helper bcb-activate /dev/mtd/mtd9 b", calls)
        self.assertEqual(state["b"], 0x8F)
        self.assertEqual(state["a"], 0x8E)
        self.assertEqual(state["active"], "b")
        self.assertTrue(any("bcb-success /dev/mtd/mtd9 a" in c for c in calls))
        self.assertTrue(any("bcb-success /dev/mtd/mtd9 b" in c for c in calls))

    def test_bcb_success_repair_and_boot64_partitions_clamp(self):
        state = {"a": 0x7F, "b": 0x8E}

        def shell(command):
            if "bcb-success" in command:
                slot = command.split()[-1]
                state[slot] = (state[slot] & 0x0F) | 0x80
                return ""
            if "bcb-status" in command:
                return f"record_block=1 slot_a={state['a']:02x} slot_b={state['b']:02x}"
            raise AssertionError(command)

        self.assertEqual(dbc.ensure_bcb_success(shell, "/tmp/h", "/dev/mtd/mtd9"), (0x8F, 0x8E))
        names = ("idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b",
                 "persist", "userdata", "misc")
        table = "dev: size erasesize name\n" + "\n".join(
            f'mtd{i}: {0x4000000 if name in ("boot_a", "boot_b") else 0x40000:08x} 00040000 "{name}"'
            for i, name in enumerate(names)
        )
        clamped = backup_device.partitions(table)
        self.assertEqual(next(p for p in clamped if p["name"] == "boot_a")["size"], 15990784)
        self.assertEqual(next(p for p in clamped if p["name"] == "boot_b")["size"], 15990784)


class DoebriteSafetyAndRollbackChecks(unittest.TestCase):
    def test_shared_gpt_detection_and_strict_partitions_clamp(self):
        stock = make_stock_boot0(shared=False)
        shared = make_stock_boot0(shared=True)
        indep = dbc.patch_gpt_64m(stock)
        self.assertFalse(dbc.is_shared_gpt(stock))
        self.assertTrue(dbc.is_shared_gpt(shared))
        self.assertFalse(dbc.is_shared_gpt(indep))

        names = ("idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b",
                 "persist", "userdata", "misc")
        bad_table = "dev: size erasesize name\n" + "\n".join(
            f'mtd{i}: {0x2000000 if name == "boot_a" else 0xF40000 if name == "boot_b" else 0x40000:08x} 00040000 "{name}"'
            for i, name in enumerate(names)
        )
        with self.assertRaisesRegex(ValueError, "Unsupported boot_a MTD size"):
            backup_device.partitions(bad_table)

    def _run_mocked_install(self, *, execute: bool, inject_write_fail: bool = False):
        import tempfile
        from types import SimpleNamespace

        stock_b0 = make_stock_boot0(shared=False)
        lk_img = bytearray(0x180000)
        struct.pack_into("<II8s", lk_img, 0, dbc.LK_MAGIC, dbc.LK_DSIZE, b"lk\0\0\0\0\0\0")
        lk_img[0x200:0x200 + dbc.LK_DSIZE] = bytes((i * 13 + 7) & 0xFF for i in range(dbc.LK_DSIZE))
        lk_img = bytes(lk_img)
        idme = b"IDME-TEST-UNIT-1" + bytes(0x1000 - 16)
        orig_bcb = b"\x00ABB\x01\x7f\x8e" + bytes(4096 - 7)
        state = {
            "brhgptpl_0": stock_b0,
            "lk_a": lk_img,
            "idme_nand": idme,
            "bcb_a": 0x7F,
            "bcb_b": 0x8E,
            "bcb_raw": orig_bcb,
            "files": {},
            "writes": [],
            "failed_once": False,
        }
        mtd_table = (
            "dev: size erasesize name\n"
            'mtd0: 00040000 00040000 "brhgptpl_0"\n'
            'mtd2: 00180000 00040000 "lk_a"\n'
            'mtd6: 00200000 00040000 "idme_nand"\n'
            'mtd9: 00200000 00040000 "misc"\n'
            'mtd12: 00500000 00040000 "tee1"\n'
            'mtd13: 00f40000 00040000 "boot_a"\n'
            'mtd14: 00500000 00040000 "tee2"\n'
            'mtd15: 00f40000 00040000 "boot_b"\n'
            'mtd16: 00800000 00040000 "persist"\n'
            'mtd17: 1bf80000 00040000 "userdata"\n'
        )

        def fake_capture(adb, *parts, timeout=300):
            if parts == ("get-state",):
                return b"recovery\n"
            if parts[0] == "exec-out":
                cmd = parts[1]
                if cmd == "cat /proc/mtd":
                    return mtd_table.encode()
                if cmd == "cat /dev/mtd/mtd0":
                    return state["brhgptpl_0"]
                if cmd == "cat /dev/mtd/mtd2":
                    return state["lk_a"]
                if cmd == "cat /dev/mtd/mtd6":
                    return state["idme_nand"]
                if cmd.startswith("cat "):
                    return state["files"][cmd[4:].strip()]
                raise AssertionError(cmd)
            if parts[0] == "shell":
                cmd = parts[-1]
                if cmd == "getprop ro.product.device":
                    return b"doebrite\n"
                if cmd == "getprop ro.echo.recovery":
                    return b"mini-1\n"
                if cmd == "id -u":
                    return b"0\n"
                if "bcb-status" in cmd:
                    return f"record_block=1 slot_a={state['bcb_a']:02x} slot_b={state['bcb_b']:02x}\n".encode()
                if "bcb-read" in cmd:
                    dest = cmd.split()[-1]
                    state["files"][dest] = state["bcb_raw"]
                    return b""
                if "bcb-write" in cmd:
                    src = cmd.split()[-1]
                    state["bcb_raw"] = state["files"][src]
                    state["bcb_a"], state["bcb_b"] = state["bcb_raw"][5], state["bcb_raw"][6]
                    state["writes"].append("bcb-write")
                    return b""
                if "bcb-success" in cmd:
                    slot = cmd.split()[-1]
                    key = "bcb_" + slot
                    state[key] = (state[key] & 0x0F) | 0x80
                    state["writes"].append(f"bcb-success:{slot}")
                    return b""
                if " write /dev/mtd/mtd0 0 " in cmd:
                    src = cmd.split()[-1]
                    payload = state["files"][src]
                    state["writes"].append("mtd0-write")
                    if inject_write_fail and not state["failed_once"]:
                        state["failed_once"] = True
                        # Simulate partial/corrupted NAND write before helper fails!
                        state["brhgptpl_0"] = b"\xff" * 4096 + payload[4096:]
                        raise RuntimeError("simulated partial Boot0 write failure")
                    state["brhgptpl_0"] = payload
                    return b""
                if " read /dev/mtd/mtd0 0 " in cmd:
                    dest = cmd.split()[-1]
                    state["files"][dest] = state["brhgptpl_0"]
                    return b""
                return b""
            raise AssertionError(parts)

        def fake_run(cmd, **kwargs):
            if "push" in cmd:
                idx = cmd.index("push")
                state["files"][cmd[idx + 2]] = Path(cmd[idx + 1]).read_bytes()
                return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            raise AssertionError(cmd)

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            args = SimpleNamespace(
                adb="adb", serial="0123456789ABCDEF", work=work,
                helper="/sbin/crumpet-rollback-mtd", ensure=True,
                execute=execute, yes=execute,
            )
            with patch.object(dbc, "_adb_capture", side_effect=fake_capture), \
                 patch.object(dbc.subprocess, "run", side_effect=fake_run), \
                 patch.object(dbc, "LK_BODY_SHA256", hashlib.sha256(lk_img[0x200:0x200 + dbc.LK_DSIZE]).hexdigest()):
                if inject_write_fail:
                    with self.assertRaises(RuntimeError):
                        dbc.install(args)
                else:
                    dbc.install(args)
            return state, stock_b0, orig_bcb

    def test_dry_run_never_mutates_bcb_or_boot0(self):
        state, stock_b0, orig_bcb = self._run_mocked_install(execute=False)
        self.assertEqual(state["writes"], [])
        self.assertEqual(state["brhgptpl_0"], stock_b0)
        self.assertEqual(state["bcb_a"], 0x7F)
        self.assertEqual(state["bcb_raw"], orig_bcb)

    def test_partial_boot0_write_rolls_back_boot0_and_bcb(self):
        state, stock_b0, orig_bcb = self._run_mocked_install(execute=True, inject_write_fail=True)
        # Forward write corrupted Boot0, rollback must restore exact stock Boot0 AND original BCB!
        self.assertEqual(state["brhgptpl_0"], stock_b0)
        self.assertEqual(state["bcb_a"], 0x7F)
        self.assertEqual(state["bcb_b"], 0x8E)
        self.assertEqual(state["bcb_raw"], orig_bcb)
        self.assertGreaterEqual(state["writes"].count("mtd0-write"), 2)
        self.assertIn("bcb-write", state["writes"])


if __name__ == "__main__":
    unittest.main()
