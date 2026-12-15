"""Offline checks for OEM-free assets, derived templates, device binding and rollback."""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from device_data import ATAG_PROPERTY, CAPTURE_SIZE, PROPERTY, build_capture_bundle, serialize_fdt
from firmware_dtb import build_firmware_template
from firmware_formats import fdt_properties, mtd_partition
from firmware_profile import (
    BLOCK,
    DERIVED,
    DONOR_OTA,
    PROFILE,
    REQUIRED_PARTITIONS,
    STOCK_REF,
    TEE1_BLOCKS,
    asset,
    build_carrier_lk_header,
    load_stock_pvt_dtb,
    tee1_zero_block,
)
from install_bootchain import (
    apply_regions,
    bootchain_status,
    device_preloader,
    extract_oem_code,
    is_stock_bootchain,
    validate_boot_layout,
    validate_tee2,
)


def update_gpt_crc(image):
    lba, count, stride = struct.unpack_from("<QII", image, 0x3048)
    start = 0x2000 + lba * 4096
    struct.pack_into("<I", image, 0x3058, zlib.crc32(image[start:start + count * stride]))
    struct.pack_into("<I", image, 0x3010, 0)
    size = struct.unpack_from("<I", image, 0x300c)[0]
    struct.pack_into("<I", image, 0x3010, zlib.crc32(image[0x3000:0x3000 + size]))


def make_synthetic_boot0(extra_partitions=None):
    """Create a valid 256 KiB Boot0 image with GPT matching REQUIRED_PARTITIONS."""
    image = bytearray(BLOCK)
    image[:0x2000] = b"BRLYT-SYNTH" + bytes(0x2000 - 11)
    # Minimal GPT header at 0x3000 with entries at LBA 2 (offset 0x4000)
    struct.pack_into("<8sIIII", image, 0x3000, b"EFI PART", 0x10000, 92, 0, 0)
    parts = list((REQUIRED_PARTITIONS | (extra_partitions or {})).items())
    struct.pack_into("<QIII", image, 0x3048, 2, len(parts), 128, 0)
    for idx, (name, (address, size)) in enumerate(parts):
        off = 0x4000 + idx * 128
        image[off:off + 16] = bytes([idx + 1]) * 16
        image[off + 16:off + 32] = bytes([idx + 0x41]) * 16
        first_lba = address // 4096
        last_lba = (address + size) // 4096 - 1
        struct.pack_into("<QQ", image, off + 32, first_lba, last_lba)
        encoded = name.encode("utf-16le")
        image[off + 56:off + 56 + len(encoded)] = encoded
    update_gpt_crc(image)
    # Deterministic preloader body and tail
    image[0x8000:0x8300] = b"MMM\x01" + b"\x11" * (0x300 - 4)
    image[0x8300:0x8300 + STOCK_REF["oem_code_size"]] = b"O" * STOCK_REF["oem_code_size"]
    image[0x2C890:] = b"\xEE" * (BLOCK - 0x2C890)
    return bytes(image)


def make_synthetic_donor():
    donor = bytearray(DONOR_OTA["preloader_size"])
    donor[0x8000:0x8004] = b"MMM\x01"
    struct.pack_into("<I", donor, 0x8020, 0x24890)  # end = 0x2C890
    donor[0x8024:0x2C890] = b"D" * (0x2C890 - 0x8024)
    return bytes(donor)


def make_synthetic_tee1():
    tee1 = bytearray(STOCK_REF["tee1_size"])
    for idx in range(STOCK_REF["tee1_size"] // BLOCK):
        tee1[idx * BLOCK:(idx + 1) * BLOCK] = bytes([idx + 0x20]) * BLOCK
    return bytes(tee1)


def make_synthetic_tee2(atf_size=0xD600, tee_offset=0xD800, tee_size=0x232C00):
    tee2 = bytearray(STOCK_REF["tee2_size"])
    struct.pack_into("<II32s", tee2, 0, 0x58881688, atf_size, b"atf")
    tee2[0x200:0x200 + atf_size] = b"\xA1" * atf_size
    struct.pack_into("<II32s", tee2, tee_offset, 0x58881688, tee_size, b"tee")
    tee2[tee_offset + 0x200:tee_offset + 0x200 + tee_size] = b"\xB2" * tee_size
    return bytes(tee2)


def synthetic_stock_ref(boot0, tee1, tee2=None, donor_end=0x2C890):
    def h(b):
        return hashlib.sha256(b).hexdigest()

    extra = {}
    if tee2 is not None:
        extra["tee2_atf_sha256"] = h(tee2[0:0xD800])
        extra["tee2_tee_sha256"] = h(tee2[0xD800:0xD800 + 0x200 + 0x232C00])
    return dict(
        STOCK_REF,
        boot0_brlyt_sha256=h(boot0[:0x2000]),
        boot0_tail_sha256=h(boot0[0x8000:]),
        boot0_after_donor_sha256=h(boot0[donor_end:]),
        tee1_blocks_sha256={str(n): h(tee1[n * BLOCK:(n + 1) * BLOCK]) for n in TEE1_BLOCKS},
        **extra,
    )


def synthetic_derived(boot0):
    oem = boot0[STOCK_REF["oem_code_offset"]:STOCK_REF["oem_code_offset"] + STOCK_REF["oem_code_size"]]
    return dict(DERIVED, **{"oem_code.bin": hashlib.sha256(oem).hexdigest()})


class BootchainChecks(unittest.TestCase):
    def test_device_validation_preserves_security_word_and_checks_rollback_separately(self):
        import device_data as data
        records = {
            "serial": dict(value=b"TESTDEVICE000001", permissions=0o444, exported=True),
            "board_id": dict(value=b"0180001400020018", permissions=0o444, exported=True),
        }
        nodes = {"/idme/" + name: {"value": record["value"],
                                  "permission": struct.pack(">I", record["permissions"])}
                 for name, record in records.items()}
        for security, rollback, accepted in ((0x46, (1, 0), True),
                                              (0x146, (1, 0), True),
                                              (0, (1, 0), True),
                                              (0xffffffff, (1, 0), True),
                                              (0x146, (2, 0), False),
                                              (0x146, (1, 1), False)):
            with self.subTest(security=security, rollback=rollback):
                words = [0] * 101
                words[0], words[7] = 100, security
                words[54], words[55] = rollback
                devinfo = struct.pack("<101I", *words)
                with patch.object(data, "parse_capture", return_value=(devinfo, b"fdt")), \
                        patch.object(data, "idme_records", return_value=records), \
                        patch.object(data.fastboot, "fdt_properties", return_value=nodes):
                    if accepted:
                        result = data.validate_device_data(b"capture", bytes(0x200000))
                        self.assertEqual(result["devinfo"], devinfo)
                    else:
                        with self.assertRaisesRegex(ValueError, "unsupported rollback profile"):
                            data.validate_device_data(b"capture", bytes(0x200000))

    def test_ensure_preserves_gpt_and_untouched_tee1_blocks(self):
        import firmware_profile
        boot0 = bytearray(make_synthetic_boot0())
        boot0[0x3038:0x3048] = b"example-unit-GPT"
        update_gpt_crc(boot0)
        boot0 = bytes(boot0)
        tee1 = bytearray(make_synthetic_tee1())
        tee1[7 * BLOCK] ^= 1
        tee1 = bytes(tee1)
        donor = make_synthetic_donor()
        ref = synthetic_stock_ref(boot0, tee1)
        derived = synthetic_derived(boot0)
        with patch.dict(firmware_profile.STOCK_REF, ref), patch.dict(firmware_profile.DERIVED, derived):
            self.assertTrue(is_stock_bootchain(boot0, tee1))
            new_boot0 = device_preloader(boot0, tee1, donor=donor)
            oem = extract_oem_code(boot0, tee1)
            new_tee1 = bytearray(tee1)
            new_tee1[0:BLOCK] = b"P" * BLOCK
            new_tee1[0x2C0000 + 0x16000:0x2C0000 + 0x16000 + len(oem)] = oem
            new_tee1 = bytes(new_tee1)
            self.assertFalse(is_stock_bootchain(new_boot0, new_tee1))
            self.assertEqual(device_preloader(new_boot0, new_tee1, donor=donor, allow_patched=True), new_boot0)
            self.assertEqual(extract_oem_code(new_boot0, new_tee1, allow_patched=True), oem)
            self.assertEqual(bootchain_status((boot0, tee1), True, (new_boot0, new_tee1)), "stock")
            self.assertEqual(bootchain_status((new_boot0, new_tee1), False, (new_boot0, new_tee1)), "already-installed")
            for mixed in ((boot0, new_tee1), (new_boot0, tee1)):
                with self.assertRaises(ValueError):
                    bootchain_status(mixed, False, (new_boot0, new_tee1))

    def test_ensure_installs_stock_skips_exact_patch_and_rejects_unknown(self):
        import build_bootchain
        import device_data
        import donor_ota
        import firmware_profile
        import install_bootchain as installer

        stock_boot0 = make_synthetic_boot0()
        stock_tee1 = make_synthetic_tee1()
        stock_tee2 = make_synthetic_tee2()
        ns6561_tee2 = make_synthetic_tee2(atf_size=0xE600, tee_offset=0xE800)
        donor = make_synthetic_donor()
        donor_atf = b"A" * DONOR_OTA["atf_size"]
        ref = synthetic_stock_ref(stock_boot0, stock_tee1, stock_tee2)
        derived = synthetic_derived(stock_boot0)

        with patch.dict(firmware_profile.STOCK_REF, ref), patch.dict(firmware_profile.DERIVED, derived):
            new_boot0 = device_preloader(stock_boot0, stock_tee1, donor=donor)
            oem = extract_oem_code(stock_boot0, stock_tee1)
            new_tee1 = bytearray(stock_tee1)
            new_tee1[0:BLOCK] = b"P" * BLOCK
            new_tee1[0x2C0000 + 0x16000:0x2C0000 + 0x16000 + len(oem)] = oem
            new_tee1 = bytes(new_tee1)

            idme = b"device identity"
            devices = {name: f"/dev/mtd/mtd{index}" for index, name in enumerate(REQUIRED_PARTITIONS)}
            table = "\n".join(
                f'{devices[name].rsplit("/", 1)[1]}: {size:08x} 00040000 "{name}"'
                for name, (_, size) in REQUIRED_PARTITIONS.items()
            )
            for state, images in (("stock", (stock_boot0, stock_tee1, stock_tee2)),
                                  ("already-installed", (new_boot0, new_tee1, stock_tee2)),
                                  ("unknown", (stock_boot0, new_tee1, stock_tee2)),
                                  ("bad-tee2", (stock_boot0, stock_tee1, ns6561_tee2))):
                with self.subTest(state=state), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    (root / "recovery-tools.json").write_text(json.dumps({
                        "crumpet-bootchain_sha256": installer.sha(b"helper")}))
                    state_images = {"brhgptpl_0": images[0], "tee1": images[1], "tee2": images[2]}
                    writes, uploaded = [], {}

                    def fake_run(cmd, **_kwargs):
                        if cmd[3] == "exec-out" and cmd[4] == "cat":
                            target = cmd[5]
                            if target == installer.BACKEND:
                                return SimpleNamespace(stdout=b"helper")
                            if target == devices["idme_nand"]:
                                return SimpleNamespace(stdout=idme)
                            if target in uploaded:
                                return SimpleNamespace(stdout=uploaded[target])
                            for name, device in devices.items():
                                if target == device:
                                    return SimpleNamespace(stdout=state_images[name])
                        if cmd[3] == "push":
                            uploaded[cmd[5]] = Path(cmd[4]).read_bytes()
                            return SimpleNamespace(stdout=b"")
                        if cmd[3] == "shell":
                            line = cmd[4]
                            if line == "cat /proc/mtd":
                                return SimpleNamespace(stdout=table.encode())
                            parts = line.split()
                            if parts[1] == "info":
                                size = next(s for n, (_, s) in REQUIRED_PARTITIONS.items() if devices[n] == parts[2])
                                return SimpleNamespace(stdout=f"size={size} erasesize=262144 writesize=4096\n".encode())
                            if parts[1] == "check":
                                return SimpleNamespace(stdout=b"")
                            if parts[1] == "write":
                                name = next(n for n, d in devices.items() if d == parts[2])
                                offset = int(parts[3])
                                blob = uploaded[parts[4]]
                                writes.append((name, offset))
                                updated = bytearray(state_images[name])
                                updated[offset:offset + len(blob)] = blob
                                state_images[name] = bytes(updated)
                                return SimpleNamespace(stdout=b"")
                            if parts[1] == "read":
                                name = next(n for n, d in devices.items() if d == parts[2])
                                offset, length = int(parts[3]), int(parts[4])
                                uploaded[parts[5]] = state_images[name][offset:offset + length]
                                return SimpleNamespace(stdout=b"")
                        raise AssertionError(cmd)

                    def candidate(output, *_args, **_kwargs):
                        output.mkdir(parents=True, exist_ok=True)
                        (output / "tee1_firmware_candidate.bin").write_bytes(new_tee1)
                        return {"mock": True}

                    args = SimpleNamespace(
                        adb="adb", serial="test", work=root / "work",
                        dummy_meid=True, button_fastboot=False,
                        ensure=True, execute=True, yes=True,
                    )
                    with patch.object(installer, "ROOT", root), \
                            patch.object(donor_ota, "load_donor_pair", return_value=(donor, donor_atf)), \
                            patch.object(device_data, "collect"), \
                            patch.object(device_data, "load_device_data", return_value={"serial": "UNIT1", "idme": idme}), \
                            patch.object(build_bootchain, "write_candidate", side_effect=candidate), \
                            patch.object(subprocess, "run", side_effect=fake_run):
                        if state in ("unknown", "bad-tee2"):
                            with self.assertRaises(ValueError):
                                installer.install(args)
                            self.assertEqual(writes, [])
                        else:
                            installer.install(args)
                            report = json.loads((root / "work/install-plan.json").read_text())
                            self.assertEqual(report["bootchain_state"], state)
                            self.assertTrue(report["tee2_verified"])
                            self.assertEqual(len(writes), 7 if state == "stock" else 0)

    def test_validate_tee2_rejects_era_mismatch_and_corruption(self):
        import firmware_profile
        boot0 = make_synthetic_boot0()
        tee1 = make_synthetic_tee1()
        good = make_synthetic_tee2()
        ref = synthetic_stock_ref(boot0, tee1, good)
        with patch.dict(firmware_profile.STOCK_REF, ref):
            rep = validate_tee2(good)
            self.assertTrue(rep["tee2_verified"])
            # Unpinned 0xE600 TEE2 must fail with clear era mismatch error.
            ns6561 = make_synthetic_tee2(atf_size=0xE600, tee_offset=0xE800)
            with self.assertRaisesRegex(ValueError, "era mismatch"):
                validate_tee2(ns6561)
            # Unsupported container size (e.g. 0xF600) must also fail with era mismatch error.
            bad_sz = make_synthetic_tee2(atf_size=0xF600, tee_offset=0xF800)
            with self.assertRaisesRegex(ValueError, "era mismatch"):
                validate_tee2(bad_sz)
            # Wrong partition length
            with self.assertRaisesRegex(ValueError, "TEE2 size"):
                validate_tee2(good[:0x241000])
            # Wrong magic/name at TEE offset
            bad_hdr = bytearray(good)
            bad_hdr[0xD800:0xD804] = b"\0\0\0\0"
            with self.assertRaisesRegex(ValueError, "TEE2 tee header"):
                validate_tee2(bytes(bad_hdr))
            # Bitflip in ATF payload caught by SHA-256 check
            bad_atf = bytearray(good)
            bad_atf[0x400] ^= 0xFF
            with self.assertRaisesRegex(ValueError, "TEE2 atf container hash"):
                validate_tee2(bytes(bad_atf))
            # Bitflip in TEE payload caught by SHA-256 check
            bad_tee = bytearray(good)
            bad_tee[0xE000] ^= 0xFF
            with self.assertRaisesRegex(ValueError, "TEE2 tee container hash"):
                validate_tee2(bytes(bad_tee))

    def test_e600_profile_bridge_and_strict_cross_profile_binding(self):
        import firmware_profile
        import install_bootchain as installer
        base_bridge = firmware_profile.asset("firmware_bridge.bin")
        self.assertEqual(firmware_profile.select_firmware_bridge(0xD600), base_bridge)
        e600_bridge = firmware_profile.select_firmware_bridge(0xE600)
        self.assertEqual(len(e600_bridge), len(base_bridge))
        self.assertEqual(struct.unpack_from("<I", e600_bridge, 0x02C4)[0], 0xE3A02CE6)
        self.assertEqual(struct.unpack_from("<I", e600_bridge, 0x02D4)[0], 0xE2861B3A)
        self.assertEqual(struct.unpack_from("<I", e600_bridge, 0x0500)[0], 0xE320F000)
        # All other bytes of firmware_bridge stay byte-identical.
        diffs = [i for i in range(len(base_bridge)) if base_bridge[i] != e600_bridge[i]]
        self.assertTrue(all(
            (0x02C4 <= i < 0x02C8) or (0x02D4 <= i < 0x02D8) or (0x0500 <= i < 0x0504)
            for i in diffs
        ))
        with self.assertRaises(ValueError):
            firmware_profile.select_firmware_bridge(0xF600)

        # Synthetic 0xE600 profile matches its own boot0/tee1 and rejects a mismatched boot0.
        h = lambda b: hashlib.sha256(b).hexdigest()
        boot0_a = make_synthetic_boot0()
        boot0_b = bytearray(boot0_a)
        boot0_b[0x8310] ^= 0x55
        boot0_b = bytes(boot0_b)
        tee1_e600 = make_synthetic_tee1()
        tee2_e600 = make_synthetic_tee2(atf_size=0xE600, tee_offset=0xE800)
        e600_prof = {
            "name": "ns6566-test",
            "boot0_tail_sha256": h(boot0_a[0x8000:]),
            "boot0_after_donor_sha256": h(boot0_a[0x2C890:]),
            "oem_code_sha256": h(boot0_a[0x8300:0x8300 + STOCK_REF["oem_code_size"]]),
            "tee1_blocks_sha256": {str(n): h(tee1_e600[n * BLOCK:(n + 1) * BLOCK]) for n in TEE1_BLOCKS},
            "tee2_atf_offset": 0,
            "tee2_atf_size": 0xE600,
            "tee2_atf_sha256": h(tee2_e600[:0xE800]),
            "tee2_tee_offset": 0xE800,
            "tee2_tee_size": 0x232C00,
            "tee2_tee_sha256": h(tee2_e600[0xE800:0xE800 + 0x200 + 0x232C00]),
        }
        with patch.object(firmware_profile, "STOCK_PROFILES", [e600_prof]), \
             patch.dict(firmware_profile.STOCK_REF, {"boot0_brlyt_sha256": h(boot0_a[:0x2000])}):
            prof, rep = installer.match_tee2_profile(tee2_e600)
            self.assertEqual(prof["name"], "ns6566-test")
            self.assertEqual(rep["tee2_atf_size"], 0xE600)
            self.assertTrue(installer.is_stock_bootchain(boot0_a, tee1_e600, profile=prof))
            self.assertFalse(installer.is_stock_bootchain(boot0_b, tee1_e600, profile=prof))
            with self.assertRaises(ValueError):
                installer.extract_oem_code(boot0_b, tee1_e600, profile=prof)

    def test_idme_records_scans_all_erase_blocks_in_full_partition(self):
        from firmware_formats import idme_records
        def make_block(serial_bytes: bytes) -> bytes:
            name = b"serial".ljust(16, b"\0")
            rec = name + struct.pack("<III", len(serial_bytes), 1, 0o444) + serial_bytes
            rec += bytes((-len(rec)) % 4)
            return (b"beefdeed2.1\0" + struct.pack("<I", 1) + rec).ljust(0x40000, b"\xff")

        blk = make_block(b"G090TEST00000001")
        for offset in (0x000000, 0x100000, 0x180000, 0x1C0000):
            with self.subTest(offset=hex(offset)):
                part = bytearray(b"\xff" * 0x200000)
                part[offset:offset + 0x40000] = blk
                parsed = idme_records(bytes(part))
                self.assertEqual(parsed["serial"]["value"], b"G090TEST00000001")
        # All-FF blank partition must fail.
        with self.assertRaises(ValueError):
            idme_records(b"\xff" * 0x200000)
        # Ambiguous distinct containers must fail.
        ambig = bytearray(b"\xff" * 0x200000)
        ambig[0x000000:0x040000] = make_block(b"G090TEST00000001")
        ambig[0x100000:0x140000] = make_block(b"G090TEST00000002")
        with self.assertRaisesRegex(ValueError, "Ambiguous IDME"):
            idme_records(bytes(ambig))

    def test_validate_boot_layout_rejects_bad_crc_and_overlap(self):
        boot0 = bytearray(make_synthetic_boot0())
        validate_boot_layout(bytes(boot0))
        bad_crc = bytearray(boot0)
        bad_crc[0x3038] ^= 1
        with self.assertRaises(ValueError):
            validate_boot_layout(bytes(bad_crc))
        # Adding an overlapping partition must fail
        overlap = bytearray(make_synthetic_boot0({"extra_overlap": (0x600000, 0x40000)}))
        with self.assertRaises(ValueError):
            validate_boot_layout(bytes(overlap))

    def test_only_replaced_tee1_blocks_require_stock_and_others_are_preserved(self):
        import build_bootchain as build
        import firmware_profile

        boot0 = make_synthetic_boot0()
        original = bytearray(make_synthetic_tee1())
        donor = make_synthetic_donor()
        donor_atf = b"A" * DONOR_OTA["atf_size"]
        ref = synthetic_stock_ref(boot0, bytes(original))
        derived = synthetic_derived(boot0)

        with patch.dict(firmware_profile.STOCK_REF, ref), patch.dict(firmware_profile.DERIVED, derived):
            original[7 * BLOCK] ^= 1
            device_preloader(boot0, bytes(original), donor=donor)
            config = dict(bridge=b"bridge", dtb=b"dtb")
            with tempfile.TemporaryDirectory() as folder, \
                    patch.object(build, "build", return_value=(b"4" * BLOCK, b"L" * BLOCK, config, {})), \
                    patch.object(build, "build_tee1_block0", return_value=b"0" * BLOCK):
                build.write_candidate(
                    Path(folder), {}, tee1=bytes(original),
                    donor_preloader=donor, donor_atf=donor_atf,
                )
                candidate = (Path(folder) / "tee1_firmware_candidate.bin").read_bytes()
            self.assertEqual(candidate[7 * BLOCK:8 * BLOCK], bytes(original[7 * BLOCK:8 * BLOCK]))
            self.assertEqual(candidate[1 * BLOCK:4 * BLOCK], tee1_zero_block() * 3)
            original[4 * BLOCK] ^= 1
            with self.assertRaises(ValueError):
                device_preloader(boot0, bytes(original), donor=donor)

    def test_capture_bundle_preserves_vm_ramdisk_and_relocates_fdt(self):
        import build_crumpet_fastboot as b
        path = os.environ.get("CRUMPET_RECOVERY")
        if not path:
            self.skipTest("set CRUMPET_RECOVERY for the VM recovery payload check")
        recovery = Path(path).read_bytes()
        kernel, ramdisk = b.recovery_kernel(recovery), b.extract_ramdisk(recovery)
        _, fdt = b.recovery_dtb(kernel)
        base, manifest = b.build(kernel, b.patch_memory_249m(fdt), ramdisk, "b", lk_loader=True)
        image, report = build_capture_bundle(base, manifest)
        self.assertEqual(image[0x9a0000:0x9a0000 + len(ramdisk)], ramdisk)
        self.assertEqual(report["ramdisk_sha256"], hashlib.sha256(ramdisk).hexdigest())
        nodes = fdt_properties(image[0x980000:0x980000 + int(report["fdt_size"], 16)])
        self.assertEqual(nodes["/chosen"][PROPERTY], b"\xa5" * CAPTURE_SIZE)
        self.assertEqual(nodes["/chosen"][ATAG_PROPERTY], b"\xa7" * 1024)
        self.assertIn(b"0x459a0000", nodes["/chosen"]["bootargs"])
        self.assertEqual(b.android_id(image).hex(), report["android_id"])
        self.assertEqual(report["persistent_operations"], [])
        with self.assertRaises(ValueError):
            build_capture_bundle(bytes(len(base)), manifest)

    def test_every_self_authored_asset_is_pinned_and_no_oem_blobs_in_assets(self):
        assets_dir = Path(__file__).resolve().parents[1] / "assets/bootchain"
        self.assertEqual(set(PROFILE["hashes"]), {"firmware_bridge.bin", "block4_bootstrap_patch.bin"})
        for name in PROFILE["hashes"]:
            self.assertTrue(asset(name))
        actual_files = {p.name for p in assets_dir.iterdir() if p.is_file()}
        self.assertEqual(actual_files, {"profile.json", "firmware_bridge.bin", "block4_bootstrap_patch.bin"})
        self.assertEqual(len(build_carrier_lk_header()), 0x200)
        self.assertEqual(len(tee1_zero_block()), BLOCK)

    def test_synthesized_template_has_no_factory_identity_and_matches_pinned_hash(self):
        try:
            stock_pvt = load_stock_pvt_dtb()
        except FileNotFoundError:
            self.skipTest("stock zImage-dtb not cached locally (run donor_ota.py --download --with-kernel)")
        template = build_firmware_template(stock_pvt)
        self.assertEqual(hashlib.sha256(template).hexdigest(), DERIVED["firmware_template.dtb"])
        nodes = fdt_properties(template)
        self.assertFalse(any(p.startswith("/idme/") for p in nodes))
        self.assertNotIn("atag,devinfo", nodes["/chosen"])
        self.assertEqual(nodes, fdt_properties(serialize_fdt(template, nodes)))

    def test_preloader_preserves_unit_gpt(self):
        import firmware_profile
        current = bytearray(make_synthetic_boot0())
        current[0x3038:0x3048] = b"example-unit-GPT"
        update_gpt_crc(current)
        tee1 = make_synthetic_tee1()
        donor = make_synthetic_donor()
        ref = synthetic_stock_ref(bytes(current), tee1)
        with patch.dict(firmware_profile.STOCK_REF, ref):
            result = device_preloader(bytes(current), tee1, donor=donor)
            self.assertEqual(result[:0x8000], bytes(current[:0x8000]))
            end = 0x8000 + struct.unpack_from("<I", donor, 0x8020)[0]
            self.assertEqual(result[end:], bytes(current[end:]))
            self.assertEqual(len(result), BLOCK)
            current[0x9000] ^= 1
            with self.assertRaises(ValueError):
                device_preloader(bytes(current), tee1, donor=donor)

    def test_partial_failure_rolls_back_failed_region_too(self):
        plan = [dict(name=str(n), old=b"old", new=b"new") for n in range(3)]
        state, calls = {p["name"]: p["old"] for p in plan}, []

        def write(item, kind):
            calls.append((item["name"], kind))
            state[item["name"]] = item[kind]
            if item["name"] == "1" and kind == "new":
                state["1"] = b"partial"
                raise OSError("simulated erase/write failure")

        with self.assertRaises(OSError):
            apply_regions(plan, write, lambda p: state[p["name"]], lambda *a, **k: None)
        self.assertEqual(calls, [("0", "new"), ("1", "new"), ("1", "old"), ("0", "old")])
        self.assertTrue(all(value == b"old" for value in state.values()))

    def test_full_verification_failure_rolls_back(self):
        item = dict(name="0", old=b"old", new=b"new")
        state = [b"old"]

        def fail():
            raise ValueError("full partition mismatch")

        with self.assertRaises(ValueError):
            apply_regions([item], lambda p, k: state.__setitem__(0, p[k]),
                          lambda p: state[0], lambda *a, **k: None, fail)
        self.assertEqual(state[0], b"old")


if __name__ == "__main__":
    unittest.main()
