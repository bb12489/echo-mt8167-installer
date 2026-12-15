import hashlib
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import install_transaction as installer


class TransactionChecks(unittest.TestCase):
    def simulate(self, failure=None, restore_failure=None, prior_patch=True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            images = root / "images"
            images.mkdir()
            for name in ("boot.img", "system.img"):
                (images / name).write_bytes(b"fixture")
            args = SimpleNamespace(work=root / "transaction", images=images, config=None,
                                   adb="adb", serial="test", expect_active_slot="a")
            transaction = installer.Transaction(args)
            names = ("misc", "boot_b", "system_b", "cache", "userdata", "tee1", "brhgptpl_0")
            original = {name: b"before-" + name.encode() for name in names}
            original["selected"] = b"a"
            original["brhgptpl_0"] = b"previous-patch" if prior_patch else b"stock"
            device = dict(original)
            calls = []

            def snapshot():
                calls.append("snapshot")
                if failure == "snapshot":
                    raise OSError("backup failed")
                transaction.save(active="a", target="b", state="prepared",
                                 entries=[dict(name=name, kind="mtd", file=name + ".bin")
                                          for name in ("boot_b", "system_b", "tee1", "brhgptpl_0")])

            def bootchain(args):
                self.assertIn("bootchain", json.loads((transaction.work / "transaction.json").read_text())["dirty"])
                calls.append("bootchain")
                device["tee1"] = b"new-tee1"
                device["brhgptpl_0"] = b"new-preloader"
                if failure in ("bootchain", "wrong-device"):
                    raise OSError("partial boot patch failed")

            def slot(args, files, record=None, activate=True, bind=None):
                self.assertIsNotNone(bind)
                bind()
                self.assertIn("slot", json.loads((transaction.work / "transaction.json").read_text())["dirty"])
                self.assertFalse(activate)
                for name in ("system_b", "boot_b", "userdata"):
                    calls.append(name)
                    device[name] = b"partial-or-new-" + name.encode()
                    if failure == name:
                        raise subprocess.CalledProcessError(1, name)
                if failure == "interrupt":
                    raise KeyboardInterrupt()

            def activate():
                calls.append("activation")
                device["misc"] = b"new-counter-data"
                if failure == "misc":
                    raise subprocess.CalledProcessError(1, "bcb-activate")
                device["selected"] = b"b"

            def finish(adb):
                calls.append("finish")
                device["cache"] = b"new-cache"
                if failure == "finish":
                    raise OSError("unmount failed")

            def bind():
                if failure == "wrong-device":
                    raise ValueError("physical device changed")

            def restore(item):
                calls.append("restore-" + item["name"])
                if restore_failure == item["name"]:
                    raise OSError("simulated restoration failure")
                device[item["name"]] = original[item["name"]]

            def selection():
                calls.append("restore-selection")
                device["selected"] = original["selected"]

            with patch.object(installer, "Transaction", return_value=transaction), \
                    patch.object(transaction, "acquire"), patch.object(transaction, "close"), \
                    patch.object(transaction, "snapshot", side_effect=snapshot), \
                    patch.object(transaction, "bind", side_effect=bind), \
                    patch.object(transaction, "validate_backups"), \
                    patch.object(transaction, "helpers"), patch.object(transaction, "unmount"), \
                    patch.object(transaction, "cleanup_staging"), \
                    patch.object(transaction, "restore_selection", side_effect=selection), \
                    patch.object(transaction, "activate_slot", side_effect=activate), \
                    patch.object(transaction, "restore_item", side_effect=restore), \
                    patch.object(transaction, "shell", side_effect=lambda cmd: device["selected"].decode() if "active-slot" in cmd else ""), \
                    patch.object(installer, "capture", return_value=b"rootfs / rootfs rw 0 0\n"), \
                    patch.object(installer.install_bootchain, "install", side_effect=bootchain), \
                    patch.object(installer.install_slot, "install", side_effect=slot), \
                    patch.object(installer.finish_install, "finish", side_effect=finish):
                if failure:
                    with self.assertRaises(RuntimeError):
                        installer.run(args)
                else:
                    installer.run(args)
            report = json.loads((transaction.work / "transaction.json").read_text())
            return device, original, report, calls

    def test_failure_at_each_write_stage_restores_prior_state(self):
        for failure in ("bootchain", "system_b", "boot_b", "userdata", "misc", "finish", "interrupt"):
            with self.subTest(failure=failure):
                device, original, report, calls = self.simulate(failure)
                for name in ("boot_b", "system_b", "tee1", "brhgptpl_0", "selected"):
                    self.assertEqual(device[name], original[name])
                self.assertEqual(report["state"], "rolled-back")
                self.assertEqual(calls[0], "snapshot")
                if failure != "bootchain":
                    self.assertLess(calls.index("restore-selection"), calls.index("restore-boot_b"))
                    self.assertLess(calls.index("restore-system_b"), calls.index("restore-brhgptpl_0"))

    def test_previously_installed_patch_and_stock_are_restored_as_found(self):
        for prior_patch in (True, False):
            device, original, _, _ = self.simulate("userdata", prior_patch=prior_patch)
            self.assertEqual(device["brhgptpl_0"], original["brhgptpl_0"])

    def test_failed_snapshot_never_starts_installation(self):
        device, original, report, calls = self.simulate("snapshot")
        self.assertEqual(device, original)
        self.assertEqual(calls, ["snapshot"])
        self.assertEqual(report["state"], "aborted-before-writes")

    def test_success_keeps_installation_and_does_not_restore(self):
        device, original, report, calls = self.simulate()
        self.assertNotEqual(device, original)
        self.assertEqual(report["state"], "committed")
        self.assertEqual(calls[-1], "finish")
        self.assertFalse(any(c.startswith("restore-") for c in calls))

    def test_restore_failure_is_reported_and_other_regions_are_attempted(self):
        device, original, report, calls = self.simulate("finish", restore_failure="system_b")
        self.assertEqual(report["state"], "rollback-required")
        self.assertNotEqual(device["system_b"], original["system_b"])
        self.assertNotEqual(device["userdata"], original["userdata"])
        self.assertEqual(device["brhgptpl_0"], original["brhgptpl_0"])
        self.assertTrue(any("system_b" in error for error in report["rollback_errors"]))

    def test_changed_physical_device_stops_all_rollback_writes(self):
        _, _, report, calls = self.simulate("wrong-device")
        self.assertEqual(report["state"], "rollback-required")
        self.assertFalse(any(c.startswith("restore-") for c in calls))

    def test_restore_memory_is_checked_against_largest_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            t.report["entries"] = [dict(kind="ubi", size=162021376)]
            for available, permitted in ((200000, True), (150000, False)):
                with patch.object(t, "shell", return_value=f"MemAvailable: {available} kB\r\r\n"):
                    if permitted:
                        t.require_restore_ram()
                    else:
                        with self.assertRaisesRegex(ValueError, "No install writes allowed"):
                            t.require_restore_ram()

    def test_full_backup_validation_rejects_changed_missing_and_wrong_slot_files(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            sizes = {"brhgptpl_0": 262144, "tee1": 5242880, "boot_b": 15990784, "system_b": 4096}
            entries = []
            for name, size in sizes.items():
                source = t.work / (name + ".bin")
                with source.open("wb") as stream:
                    stream.truncate(size)
                entries.append(dict(name=name, file=source.name, size=size, sha256=installer.digest(source),
                                    kind="ubi" if name == "system_b" else "mtd"))
            t.report.update(target="b", active="a", entries=entries)
            t.validate_backups()
            original_hash = entries[-1]["sha256"]
            entries[-1]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "incomplete or changed"):
                t.validate_backups()
            entries[-1]["sha256"] = original_hash
            entries[-1]["file"] = "../outside.bin"
            with self.assertRaisesRegex(ValueError, "filename"):
                t.validate_backups()
            entries[-1]["file"] = "system_b.bin"
            t.report["target"] = "a"
            with self.assertRaises(ValueError):
                t.validate_backups()
            t.report["target"] = "b"
            (t.work / "system_b.bin").unlink()
            with self.assertRaises(OSError):
                t.validate_backups()

    def test_raw_rollback_rewrites_only_changed_erase_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            t.remote = "/tmp/test-transaction"
            block = installer.BLOCK
            before = b"a" * block + b"b" * block
            current = [before[:block] + b"changed".ljust(block, b"x")]
            (t.work / "boot_b.bin").write_bytes(before)
            (t.work / "restore-block.bin").write_bytes(bytes(block))
            remote = [b""]
            writes = []

            def shell(command):
                fields = command.split()
                offset = int(fields[3])
                if fields[1] == "read":
                    remote[0] = current[0][offset:offset + block]
                elif fields[1] == "write":
                    writes.append(offset)
                    current[0] = current[0][:offset] + remote[0] + current[0][offset + block:]
                else:
                    self.fail(command)
                return ""

            def upload(source, destination, expected):
                self.assertEqual(installer.digest(source), expected)
                remote[0] = source.read_bytes()

            with patch.object(t, "shell", side_effect=shell), patch.object(t, "bind"), \
                    patch.object(t, "upload", side_effect=upload), \
                    patch.object(t, "remote_digest", side_effect=lambda path: hashlib.sha256(remote[0]).hexdigest()):
                t.restore_raw(dict(name="boot_b", file="boot_b.bin"), "/dev/mtd/mtd16")
            self.assertEqual(writes, [block])
            self.assertEqual(current[0], before)

    def test_ubi_restore_uses_exact_backup_bytes_without_an_os_header_requirement(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            t.remote = "/tmp/test-transaction"
            before = b"previous-opaque-volume".ljust(4096, b"\xff")
            source = t.work / "system_b.bin"
            source.write_bytes(before)
            item = dict(name="system_b", kind="ubi", file=source.name, size=len(before), sha256=installer.digest(source))
            current = [b"partial"]
            commands = []

            @contextmanager
            def staging(shell, size, name, userdata_ready):
                self.assertEqual(size, len(before))
                self.assertFalse(userdata_ready)
                yield "/tmp/crumpet-slot.ABCDEFGH"

            def shell(command):
                commands.append(command)
                self.assertIn("crumpet-rollback-ubi restore /dev/ubi1_1", command)
                current[0] = before
                return ""

            with patch.object(t, "bind"), patch.object(t, "device", return_value="/dev/ubi1_1"), \
                    patch.object(t, "upload") as uploaded, patch.object(t, "shell", side_effect=shell), \
                    patch.object(t, "remote_digest", side_effect=lambda path: hashlib.sha256(current[0]).hexdigest()), \
                    patch.object(installer.install_slot, "staging_directory", side_effect=staging):
                t.restore_item(item)
            uploaded.assert_called_once_with(source, "/tmp/crumpet-slot.ABCDEFGH/system.img", item["sha256"])
            self.assertEqual(current[0], before)
            self.assertEqual(len(commands), 1)

    def test_resume_loads_the_same_binding_and_rollback_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction")
            t = installer.Transaction(args)
            t.save(dirty=["bootchain"], state="rollback-required", idme_sha256="a" * 64, active="a", target="b")
            resumed = installer.Transaction(args, resume=True)
            self.assertEqual(resumed.report, t.report)
            self.assertEqual(resumed.work, t.work)

    def test_shell_error_includes_native_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            error = subprocess.CalledProcessError(1, ["adb", "shell", "native-command"],
                                                 output=b"", stderr=b"mtdtool: write: Input/output error")
            with patch.object(installer, "capture", side_effect=error):
                with self.assertRaisesRegex(installer.RecoveryCommandError, "Input/output error"):
                    t.shell("native-command")

    def test_post_restore_error_is_accepted_only_after_bytes_and_ubi_state_match(self):
        for mode in ("post-write", "different-bytes", "corrupted-volume"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
                t.remote = "/tmp/test-transaction"
                source = t.work / "system_b.bin"
                source.write_bytes(b"original".ljust(4096, b"\xff"))
                expected = installer.digest(source)
                item = dict(name="system_b", kind="ubi", file=source.name, size=4096, sha256=expected)
                checksum = ["0" * 64]
                @contextmanager
                def staging(*args):
                    yield "/tmp/crumpet-slot.ABCDEFGH"
                def shell(command):
                    if " restore " in command:
                        if mode != "different-bytes": checksum[0] = expected
                        raise subprocess.CalledProcessError(1, command, stderr=b"post-write node error")
                    if command.endswith("/corrupted"): return "1" if mode == "corrupted-volume" else "0"
                    if command.endswith("/upd_marker"): return "0"
                    self.assertIn(" block /dev/ubi1_1", command)
                    return ""
                with patch.object(t, "bind"), patch.object(t, "device", return_value="/dev/ubi1_1"), \
                        patch.object(t, "upload"), patch.object(t, "shell", side_effect=shell), \
                        patch.object(t, "remote_digest", side_effect=lambda path: checksum[0]), \
                        patch.object(installer.install_slot, "staging_directory", side_effect=staging):
                    if mode == "post-write": t.restore_item(item)
                    else:
                        with self.assertRaises(subprocess.CalledProcessError): t.restore_item(item)

    def test_activation_uses_bundled_helper_and_checks_slot_before_and_after(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            t.remote = "/tmp/test-transaction"
            t.report.update(active="a", target="b", inventory=[dict(name="misc", index=9)])
            for initial in ("a", "b"):
                active = [initial]
                calls = []
                def shell(command):
                    calls.append(command)
                    if command == "/sbin/crumpet-active-slot.sh": return active[0]
                    self.assertEqual(command, "/tmp/test-transaction/crumpet-rollback-mtd bcb-activate /dev/mtd/mtd9 b")
                    active[0] = "b"
                    return "verified commit"
                with patch.object(t, "bind"), patch.object(t, "shell", side_effect=shell):
                    if initial == "a": t.activate_slot()
                    else:
                        with self.assertRaises(ValueError): t.activate_slot()
                self.assertEqual(any("bcb-activate" in c for c in calls), initial == "a")


    def test_raw_rollback_restores_block_when_comparison_read_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            t = installer.Transaction(SimpleNamespace(adb="adb", serial="test", work=Path(directory) / "transaction"))
            t.remote = "/tmp/test-transaction"
            block = installer.BLOCK
            before = b"a" * block + b"b" * block
            current = [before[:block] + b"damaged".ljust(block, b"z")]
            (t.work / "boot_b.bin").write_bytes(before)
            (t.work / "restore-block.bin").write_bytes(bytes(block))
            remote = [b""]
            writes = []

            def shell(command):
                fields = command.split()
                offset = int(fields[3])
                if fields[1] == "read":
                    if offset == block:
                        raise subprocess.CalledProcessError(1, command, stderr=b"ECC uncorrectable read error")
                    remote[0] = current[0][offset:offset + block]
                elif fields[1] == "write":
                    writes.append(offset)
                    current[0] = current[0][:offset] + remote[0] + current[0][offset + block:]
                return ""

            def upload(source, destination, expected):
                remote[0] = source.read_bytes()

            with patch.object(t, "shell", side_effect=shell), patch.object(t, "bind"), \
                    patch.object(t, "upload", side_effect=upload), \
                    patch.object(t, "remote_digest", side_effect=lambda path: hashlib.sha256(remote[0]).hexdigest()):
                t.restore_raw(dict(name="boot_b", file="boot_b.bin"), "/dev/mtd/mtd16")
            self.assertEqual(writes, [block])
            self.assertEqual(current[0], before)

    def test_post_poweroff_journal_error_does_not_trigger_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            images = root / "images"
            images.mkdir()
            for name in ("boot.img", "system.img"):
                (images / name).write_bytes(b"fixture")
            args = SimpleNamespace(work=root / "transaction", images=images, config=None,
                                   adb="adb", serial="test", expect_active_slot="a")
            t = installer.Transaction(args)
            orig_save = t.save

            def fail_committed(**values):
                if values.get("state") == "committed":
                    raise OSError("disk full")
                return orig_save(**values)

            with patch.object(installer, "Transaction", return_value=t), \
                    patch.object(t, "acquire"), patch.object(t, "close"), \
                    patch.object(t, "snapshot"), patch.object(t, "bind"), \
                    patch.object(t, "activate_slot"), \
                    patch.object(t, "rollback") as rollback_mock, \
                    patch.object(t, "save", side_effect=fail_committed), \
                    patch.object(installer.install_bootchain, "install"), \
                    patch.object(installer.install_slot, "install"), \
                    patch.object(installer.finish_install, "finish"):
                with self.assertRaisesRegex(RuntimeError, "poweroff was confirmed.*persisting"):
                    installer.run(args)
                rollback_mock.assert_not_called()

if __name__ == "__main__":
    unittest.main()
