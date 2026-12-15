import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import backup_device as backup


NAMES = ("idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b", "persist", "userdata", "misc")
TABLE = "dev: size erasesize name\n" + "\n".join(
    f'mtd{i}: 00000004 00000004 "{name}"' for i, name in enumerate(NAMES))


class BackupChecks(unittest.TestCase):
    def test_partition_inventory_rejects_missing_duplicate_and_invalid_geometry(self):
        self.assertEqual(len(backup.partitions(TABLE)), len(NAMES))
        for invalid in (TABLE.replace('"userdata"', '"other"'), TABLE + '\nmtd0: 00000004 00000004 "extra"',
                        TABLE.replace("00000004 00000004", "00000003 00000004"), TABLE + "\ninvalid"):
            with self.assertRaises(ValueError):
                backup.partitions(invalid)

    def test_storage_mounts_preserve_ram_root_and_decode_paths(self):
        mounts = "rootfs / rootfs rw 0 0\n/dev/ubi1_3 /data ubifs rw 0 0\n/dev/ubi1_2 /data/cache ubifs rw 0 0\n"
        self.assertEqual(backup.storage_mounts(mounts), ["/data/cache", "/data"])
        self.assertEqual(backup.storage_mounts('/dev/ubi1_3 /my\\040data ubifs rw 0 0\n'), ["/my data"])
        with self.assertRaises(ValueError):
            backup.storage_mounts("/dev/ubiblock1_0 / squashfs ro 0 0\n")

    def test_stream_is_binary_and_published_only_after_independent_verification(self):
        data = b"\x00\x1a\r\n\xff"
        digest = hashlib.sha256(data).hexdigest()
        for failure in (None, "short", "hash", "read"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "userdata.bin"

                def run(argv, **kwargs):
                    kwargs["stdout"].write(data[:-1] if failure == "short" else data)
                    if failure == "read":
                        raise subprocess.CalledProcessError(1, argv)
                    return subprocess.CompletedProcess(argv, 0)

                with patch.object(backup.subprocess, "run", side_effect=run), \
                        patch.object(backup, "capture", return_value=(("0" * 64 if failure == "hash" else digest) + "  /dev/mtd/mtd7").encode()):
                    if failure:
                        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                            backup.copy_partition(["adb"], "/dev/mtd/mtd7", len(data), target)
                        self.assertFalse(target.exists())
                    else:
                        self.assertEqual(backup.copy_partition(["adb"], "/dev/mtd/mtd7", len(data), target), digest)
                        self.assertEqual(target.read_bytes(), data)

    def test_backup_covers_all_partitions_and_restores_mounts_on_failure(self):
        for failed in (False, True):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as folder:
                output = Path(folder) / "new-backup"
                mounted = [True]
                copied = []

                def capture(adb, *parts):
                    command = parts[-1]
                    if parts == ("get-state",):
                        return b"recovery"
                    if command == "getprop ro.product.device":
                        return b"crumpet"
                    if command == "getprop ro.echo.recovery":
                        return b"mini-1"
                    if command == "id -u":
                        return b"0"
                    if command == "cat /proc/mtd":
                        return TABLE.encode()
                    if command == "cat /proc/mounts":
                        return b"/dev/ubi1_3 /data ubifs rw 0 0\n" if mounted[0] else b"rootfs / rootfs rw 0 0\n"
                    if "/sbin/crumpet-mount.sh unmount /data" in command:
                        mounted[0] = False
                    if "/sbin/crumpet-mount.sh mount /data" in command:
                        mounted[0] = True
                    return b"DATA"

                def copy(adb, device, size, destination):
                    self.assertFalse(mounted[0])
                    if failed:
                        raise ValueError("simulated read error")
                    copied.append(device)
                    destination.write_bytes(b"DATA")
                    return hashlib.sha256(b"DATA").hexdigest()

                with patch.object(backup, "capture", side_effect=capture), \
                        patch.object(backup, "copy_partition", side_effect=copy):
                    args = SimpleNamespace(adb="adb", serial="test", output=output)
                    if failed:
                        with self.assertRaises(ValueError):
                            backup.backup(args)
                    else:
                        backup.backup(args)
                self.assertTrue(mounted[0])
                manifest = json.loads((output / "manifest.json").read_text())
                self.assertEqual(manifest["state"], "incomplete" if failed else "complete")
                if not failed:
                    self.assertEqual(len(copied), len(NAMES))
                    self.assertEqual({p["name"] for p in manifest["partitions"]}, set(NAMES))
                    self.assertFalse(manifest["includes_oob"])
                    self.assertFalse(manifest["includes_unexposed_bbt_tail"])
                    self.assertEqual(len((output / "SHA256SUMS").read_text().splitlines()), len(NAMES))


if __name__ == "__main__":
    unittest.main()
