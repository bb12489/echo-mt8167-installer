import argparse
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import install_slot


class SlotInstallerChecks(unittest.TestCase):
    def test_write_data_requires_an_explicit_boolean_true(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "install.json"
            for values in ({}, {"write_data": False, "adb": {"public_key_file": "missing.pub"}}):
                config.write_text(json.dumps(values))
                self.assertEqual(install_slot.provisions(config), {})
            config.write_text('{"write_data": "true"}')
            with self.assertRaisesRegex(ValueError, "write_data must be true or false"):
                install_slot.provisions(config)

    def test_wifi_key_is_derived_and_adb_is_optional(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "install.json"
            values = {"write_data": True, "wifi": {"ssid": "IEEE", "password": "password"}, "adb": {"public_key_file": ""}}
            config.write_text(json.dumps(values))
            files = install_slot.provisions(config)
            self.assertEqual(set(files), {"wifi.conf"})
            self.assertIn(b"ssid=49454545", files["wifi.conf"])
            self.assertIn(b"psk=f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e", files["wifi.conf"])
            self.assertNotIn(b"password", files["wifi.conf"])
            key = base64.b64encode(struct.pack("<I", 64) + bytes(516) + struct.pack("<I", 65537))
            values["adb"]["public_key_file"] = "adbkey.pub"
            config.write_text(json.dumps(values))
            key_file = root / "adbkey.pub"
            key_file.write_bytes(key + b" pc@fixture\n")
            self.assertEqual(install_slot.provisions(config)["adb.pub"], key + b"\n")
            with self.assertRaisesRegex(ValueError, "Set either"):
                install_slot.provisions(config, key_file)
            key_file.write_bytes(b"-----BEGIN PRIVATE KEY-----\n")
            with self.assertRaisesRegex(ValueError, "Invalid Android ADB public key"):
                install_slot.provisions(config)
            key_file.write_bytes(key + b" pc@fixture\n")
            values["adb"]["public_key_file"] = ""
            config.write_text(json.dumps(values))
            self.assertEqual(install_slot.provisions(config, key_file)["adb.pub"], key + b"\n")
            values["write_data"] = False
            config.write_text(json.dumps(values))
            with self.assertRaisesRegex(ValueError, "write_data enabled"):
                install_slot.provisions(config, key_file)

    def test_activation_follows_flash_and_provisioning(self):
        for provision_enabled, fail in ((True, False), (True, True), (False, False)):
            with self.subTest(provision_enabled=provision_enabled, fail=fail):
                steps = []

                def shell(command):
                    steps.append(command)
                    if command == "/sbin/crumpet-active-slot.sh":
                        return "a"
                    if command == "cat /proc/meminfo":
                        return "MemAvailable: 200000 kB"
                    if "mktemp -d /tmp/crumpet-slot" in command:
                        return "/tmp/crumpet-slot.ABCDEFGH"
                    if "mktemp -d /data/echomuse-clean-v1-b" in command:
                        return "/data/echomuse-clean-v1-b/install.ABCDEFGH"
                    return ""

                def put(path, contents):
                    steps.append(path)
                    if fail and path.endswith("/wifi.conf"):
                        raise subprocess.CalledProcessError(1, "fixture")

                files = {"wifi.conf": b"fixture"} if provision_enabled else {}
                with tempfile.TemporaryDirectory() as directory:
                    args = argparse.Namespace(images=Path(directory), expect_active_slot="a")
                    for name in install_slot.FILES:
                        (args.images / name).write_bytes(bytes(4096))
                    with patch.object(install_slot.subprocess, "run"):
                        if fail:
                            with self.assertRaises(subprocess.CalledProcessError):
                                install_slot.write_slot(args, ["adb"], shell, put, files)
                        else:
                            install_slot.write_slot(args, ["adb"], shell, put, files)
                writes = [step for step in steps if "crumpet-flash.sh" in step]
                self.assertEqual(writes, [
                    "/sbin/crumpet-flash.sh system_b /tmp/crumpet-slot.ABCDEFGH/system.img --raw",
                    "/sbin/crumpet-flash.sh boot_b /tmp/crumpet-slot.ABCDEFGH/boot.img --raw",
                ])
                provision = [i for i, step in enumerate(steps) if step.endswith("/wifi.conf")]
                self.assertEqual(len(provision), int(provision_enabled))
                if provision_enabled:
                    self.assertLess(steps.index(writes[-1]), provision[0])
                activations = [i for i, step in enumerate(steps) if "crumpet-bcb.sh activate b" in step]
                if fail:
                    self.assertEqual(activations, [])
                else:
                    self.assertEqual(len(activations), 1)
                    self.assertLess(provision[0] if provision_enabled else steps.index(writes[-1]), activations[0])

    def test_ram_staging_releases_each_image_before_the_next_upload(self):
        steps = self.run_staging()
        scratch = "/tmp/crumpet-slot.ABCDEFGH"
        ordered = [
            "mount -t tmpfs -o size=127475712,mode=0700 tmpfs " + scratch,
            "push " + scratch + "/system.img",
            "/sbin/crumpet-flash.sh system_b " + scratch + "/system.img --raw",
            "set -e; rm -f " + scratch + "/boot.img " + scratch + "/system.img; umount " + scratch,
            "push " + scratch + "/boot.img",
            "/sbin/crumpet-flash.sh boot_b " + scratch + "/boot.img --raw",
            "set -e; rm -f " + scratch + "/boot.img " + scratch + "/system.img; umount " + scratch,
        ]
        positions = []
        for step in ordered:
            positions.append(steps.index(step, positions[-1] + 1 if positions else 0))
        self.assertEqual(positions, sorted(positions))
        self.assertFalse(any(step.startswith("push /data") for step in steps))
        unmount = next(i for i, step in enumerate(steps) if "umount " in step)
        activate = next(i for i, step in enumerate(steps) if "crumpet-bcb.sh activate" in step)
        self.assertLess(unmount, activate)

    def test_insufficient_ram_stops_before_upload_or_flash(self):
        steps = []
        with self.assertRaisesRegex(ValueError, "Insufficient staging space"):
            self.run_staging(steps, memory_kib=100000)
        self.assertFalse(any("push " in step or "crumpet-flash.sh" in step or
                             "crumpet-bcb.sh activate" in step for step in steps))

    def test_failed_transfer_or_flash_cleans_ram_without_activation(self):
        for failure in ("push", "flash", "mount"):
            with self.subTest(failure=failure):
                steps = []
                expected = ValueError if failure == "flash" else subprocess.CalledProcessError
                with self.assertRaises(expected):
                    self.run_staging(steps, failure=failure)
                self.assertFalse(any("crumpet-bcb.sh activate" in step for step in steps))
                self.assertTrue(any("rmdir /tmp/crumpet-slot." in step for step in steps))
                self.assertEqual(any("umount " in step for step in steps), failure != "mount")

    def test_userdata_is_preferred_even_when_ram_cannot_hold_the_image(self):
        steps = self.run_staging(memory_kib=0, userdata_free_kib=(200000, 200000))
        self.assertEqual([s for s in steps if s.startswith("push ")], [
            "push /data/.crumpet-slot.ABCDEFGH/system.img",
            "push /data/.crumpet-slot.ABCDEFGH/boot.img",
        ])
        self.assertNotIn("cat /proc/meminfo", steps)
        self.assertFalse(any("umount " in s for s in steps))

    def test_storage_is_reselected_for_each_image(self):
        for free, expected in (((65000, 65000), ("/tmp/crumpet-slot", "/data/.crumpet-slot")),
                               ((200000, 0), ("/data/.crumpet-slot", "/tmp/crumpet-slot"))):
            with self.subTest(free=free):
                steps = self.run_staging(userdata_free_kib=free)
                self.assertEqual(steps.count("df -Pk /data"), 2)
                self.assertEqual([s for s in steps if s.startswith("push ")], [
                    f"push {expected[0]}.ABCDEFGH/system.img",
                    f"push {expected[1]}.ABCDEFGH/boot.img",
                ])
                first_cleanup = next(i for i, s in enumerate(steps) if "rmdir " in s)
                second_check = steps.index("df -Pk /data", steps.index("df -Pk /data") + 1)
                self.assertLess(first_cleanup, second_check)

    def test_failed_userdata_transfer_or_flash_removes_staging_without_activation(self):
        for failure in ("push", "flash"):
            with self.subTest(failure=failure):
                steps = []
                expected = ValueError if failure == "flash" else subprocess.CalledProcessError
                with self.assertRaises(expected):
                    self.run_staging(steps, failure=failure, userdata_free_kib=(200000, 200000))
                self.assertTrue(any("rm -f /data/.crumpet-slot." in s for s in steps))
                self.assertTrue(any("rmdir /data/.crumpet-slot." in s for s in steps))
                self.assertFalse(any("crumpet-bcb.sh activate" in s for s in steps))

    def test_temporary_paths_are_journaled_before_uploading(self):
        steps = []
        self.run_staging(steps, userdata_free_kib=(65000, 65000),
                         record=lambda path: steps.append("journal " + path))
        transfer_steps = [s for s in steps if s.startswith(("journal ", "push "))]
        self.assertEqual(transfer_steps, [
            "journal /tmp/crumpet-slot.ABCDEFGH",
            "push /tmp/crumpet-slot.ABCDEFGH/system.img",
            "journal /data/.crumpet-slot.ABCDEFGH",
            "push /data/.crumpet-slot.ABCDEFGH/boot.img",
        ])

    def test_failed_journal_stops_transfer_and_cleans_empty_staging(self):
        steps = []
        def record(path):
            raise OSError("host journal disk full")
        with self.assertRaises(OSError):
            self.run_staging(steps, record=record)
        self.assertFalse(any(s.startswith("push ") or "crumpet-flash.sh" in s or "activate" in s for s in steps))
        self.assertTrue(any("rmdir /tmp/crumpet-slot." in s for s in steps))

    def run_staging(self, steps=None, memory_kib=200000, failure=None, userdata_free_kib=(0, 0), record=None):
        if steps is None:
            steps = []
        free = iter(userdata_free_kib)

        def shell(command):
            steps.append(command)
            if command == "/sbin/crumpet-active-slot.sh":
                return "a"
            if command == "cat /proc/meminfo":
                return f"MemTotal: 235980 kB\r\r\nMemAvailable: {memory_kib} kB\r\r\n"
            if command == "df -Pk /data":
                return ("Filesystem 1024-blocks Used Available Capacity Mounted on\r\r\n"
                        f"/dev/ubi1_3 300000 100000 {next(free)} 40% /data\r\r\n")
            if "mktemp -d /tmp/crumpet-slot" in command:
                return "/tmp/crumpet-slot.ABCDEFGH"
            if "mktemp -d /data/.crumpet-slot" in command:
                return "/data/.crumpet-slot.ABCDEFGH"
            if (failure == "flash" and "crumpet-flash.sh" in command or
                    failure == "mount" and command.startswith("mount -t tmpfs")):
                raise subprocess.CalledProcessError(1, command, stderr=b"fixture failure")
            return ""

        def upload(command, **kwargs):
            self.assertEqual(command[1], "push")
            steps.append("push " + command[-1])
            if failure == "push":
                raise subprocess.CalledProcessError(1, command)

        with tempfile.TemporaryDirectory() as directory:
            args = argparse.Namespace(images=Path(directory), expect_active_slot="a")
            for name, size in (("boot.img", 7428096), ("system.img", 123281408)):
                with (args.images / name).open("wb") as image:
                    image.truncate(size)
            with patch.object(install_slot.subprocess, "run", side_effect=upload):
                install_slot.write_slot(args, ["adb"], shell, lambda *a: None, {}, record)
        return steps

    def test_unmount_target_system_unmounts_in_use_ubiblock_before_flash(self):
        mounted = ["/system_b"]
        unmounted = []

        def shell(command):
            if command.startswith("readlink -f /dev/crumpet/ubi/system_b"):
                return "/dev/ubi1_1"
            if command == "cat /proc/mounts":
                if mounted:
                    return "/dev/block/ubiblock1_1 /system_b squashfs ro 0 0\n/dev/ubi1_3 /data ubifs rw 0 0\n"
                return "/dev/ubi1_3 /data ubifs rw 0 0\n"
            if command == "umount /system_b":
                unmounted.append("/system_b")
                mounted.clear()
                return ""
            return ""

        install_slot.unmount_target_system(shell, "b")
        self.assertEqual(unmounted, ["/system_b"])

    def test_unmount_target_system_fails_if_mount_persists(self):
        def shell(command):
            if command.startswith("readlink -f /dev/crumpet/ubi/system_b"):
                return "/dev/ubi1_1"
            if command == "cat /proc/mounts":
                return "/dev/ubiblock1_1 /system_b squashfs ro 0 0\n"
            return ""

        with self.assertRaisesRegex(ValueError, "remains mounted"):
            install_slot.unmount_target_system(shell, "b")

    def test_bind_callback_is_invoked_before_flashing_and_provisioning(self):
        events = []

        def shell(command):
            if command == "/sbin/crumpet-active-slot.sh":
                return "a"
            if command == "cat /proc/meminfo":
                return "MemAvailable: 200000 kB"
            if "mktemp -d /tmp/crumpet-slot" in command:
                return "/tmp/crumpet-slot.ABCDEFGH"
            if "mktemp -d /data/echomuse-clean-v1-b" in command:
                return "/data/echomuse-clean-v1-b/install.ABCDEFGH"
            if "crumpet-flash.sh" in command:
                events.append("flash:" + command.split()[1])
            return ""

        def put(path, contents):
            if path.endswith("/wifi.conf"):
                events.append("provision")

        with tempfile.TemporaryDirectory() as directory:
            args = argparse.Namespace(images=Path(directory), expect_active_slot="a")
            for name in install_slot.FILES:
                (args.images / name).write_bytes(bytes(4096))
            with patch.object(install_slot.subprocess, "run"):
                install_slot.write_slot(
                    args, ["adb"], shell, put, {"wifi.conf": b"x"},
                    activate=False, bind=lambda: events.append("bind"),
                )
        # Expect bind before each flash and before provisioning
        self.assertIn("flash:system_b", events)
        self.assertIn("flash:boot_b", events)
        self.assertIn("provision", events)
        self.assertEqual(events[events.index("flash:system_b") - 1], "bind")
        self.assertEqual(events[events.index("flash:boot_b") - 1], "bind")
        self.assertEqual(events[events.index("provision") - 1], "bind")
