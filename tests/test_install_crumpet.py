"""Offline tests for the cross-platform Linux/macOS/Windows Crumpet installer wizard."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import install_crumpet as wizard


class TestInstallCrumpetWizard(unittest.TestCase):
    def test_validate_mode_flag_conflicts(self):
        parser = wizard.build_parser()
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--root-adb"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--images", "/tmp"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--images", "/tmp"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--usb-only"]))

        # Valid combinations must pass
        wizard.validate_mode_flags(parser.parse_args(["--bootchain-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--usb-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--config", "echomuse-install.json"]))

    def test_parse_adb_devices(self):
        listing = (
            "List of devices attached\n"
            "0123456789ABCDEF\trecovery\n"
            "192.0.2.10:5555\toffline\n"
            "\n"
        )
        self.assertEqual(
            wizard.parse_adb_devices(listing),
            [("0123456789ABCDEF", "recovery"), ("192.0.2.10:5555", "offline")],
        )

    def test_resolve_config_adb_public_key(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "echomuse-install.json"
            # Empty public_key_file -> None
            cfg.write_text(json.dumps({"write_data": False, "adb": {"public_key_file": ""}}))
            self.assertIsNone(wizard.resolve_config_adb_public_key(cfg))

            # Relative key path resolves relative to JSON directory
            key = root / "my.pub"
            key.write_text("QAAA" + "A" * 696 + " user@linux\n")
            cfg.write_text(json.dumps({"write_data": False, "adb": {"public_key_file": "my.pub"}}))
            self.assertEqual(wizard.resolve_config_adb_public_key(cfg), key.resolve())

            # Missing key raises
            cfg.write_text(json.dumps({"write_data": False, "adb": {"public_key_file": "missing.pub"}}))
            with self.assertRaisesRegex(RuntimeError, "was not found"):
                wizard.resolve_config_adb_public_key(cfg)

    def test_detect_linux_fastboot_sysfs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            dev = root / "dev"
            sysfs.mkdir()
            (dev / "001").mkdir(parents=True)
            # Empty -> not found
            self.assertEqual(wizard.detect_linux_fastboot_sysfs(sysfs, dev), (False, None, False))

            # Add matching Crumpet Fastboot 0bb4:0c01 entry
            usb_dev = sysfs / "1-2"
            usb_dev.mkdir()
            (usb_dev / "idVendor").write_text("0bb4\n")
            (usb_dev / "idProduct").write_text("0c01\n")
            (usb_dev / "busnum").write_text("1\n")
            (usb_dev / "devnum").write_text("5\n")
            node = dev / "001" / "005"
            node.write_bytes(b"")

            found, devnode, rw_ok = wizard.detect_linux_fastboot_sysfs(sysfs, dev)
            self.assertTrue(found)
            self.assertEqual(devnode, node)
            self.assertTrue(rw_ok)

    def test_check_only_modes_with_stubbed_bundle_and_adb(self):
        with tempfile.TemporaryDirectory() as td:
            fake_bundle = Path(td)
            for rel in (*wizard.REQUIRED_BUNDLE_FILES, wizard.INITRAMFS_ASSET):
                p = fake_bundle / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"stub")
            (fake_bundle / "echomuse-install.json").write_text('{"write_data":false,"adb":{"public_key_file":""}}')

            def fake_run_checked(cmd, desc):
                if "-c" in cmd:
                    return "3.11.0"
                if "version" in cmd:
                    return "Android Debug Bridge version 1.0.41"
                if "--check-assets" in cmd:
                    return "Root-ADB assets verified (1 adbd profile(s))"
                raise AssertionError(f"Unexpected command: {cmd}")

            parser = wizard.build_parser()
            with patch.object(wizard, "find_adb", return_value="/usr/bin/adb"), \
                    patch.object(wizard, "run_checked", side_effect=fake_run_checked):
                wizard.run_wizard(parser.parse_args(["--bootchain-only", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--root-adb", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--root-adb", "--usb-only", "--check-only"]), bundle=fake_bundle)


if __name__ == "__main__":
    unittest.main()
