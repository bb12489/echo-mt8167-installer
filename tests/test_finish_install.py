from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import finish_install as finish


MOUNTS = ("rootfs / rootfs rw 0 0\n"
          "/dev/crumpet/ubi/userdata /data ubifs rw 0 0\n"
          "/dev/crumpet/ubi/userdata /sdcard ubifs rw 0 0\n"
          "/dev/crumpet/ubi/cache /cache ubifs rw 0 0\n"
          "/dev/ubiblock1_0 /system_a squashfs ro 0 0\n")


class FinishChecks(unittest.TestCase):
    def test_only_writable_nand_mounts_are_selected(self):
        self.assertEqual(set(finish.writable_mounts(MOUNTS)), {"/data", "/sdcard", "/cache"})
        self.assertEqual(finish.writable_mounts("/dev/ubi1_3 /my\\040data ubifs rw 0 0\n"), ["/my data"])

    def test_sync_unmount_verification_precedes_poweroff_and_failure_stops_it(self):
        for failure in (None, "umount", "still-mounted", "wrong-device"):
            with self.subTest(failure=failure):
                mounts = [MOUNTS]
                calls = []

                def capture(adb, *parts):
                    command = parts[-1]
                    calls.append(command)
                    if parts == ("get-state",):
                        return b"recovery"
                    if command == "getprop ro.product.device":
                        return b"other" if failure == "wrong-device" else b"crumpet"
                    if command == "getprop ro.echo.recovery":
                        return b"mini-1"
                    if command == "id -u":
                        return b"0"
                    if command == "cat /proc/mounts":
                        return mounts[0].encode()
                    if command.startswith("umount "):
                        if failure == "umount":
                            raise subprocess.CalledProcessError(1, command)
                        if failure != "still-mounted":
                            target = command.split()[1]
                            mounts[0] = "\n".join(line for line in mounts[0].splitlines() if line.split()[1] != target) + "\n"
                    if command == "poweroff -f || reboot -p":
                        self.assertEqual(finish.writable_mounts(mounts[0]), [])
                        self.assertGreaterEqual(calls.count("sync"), 2)
                    if command == "devices":
                        return b"List of devices attached\n\n"
                    return b""

                with patch.object(finish, "capture", side_effect=capture), \
                        patch.object(finish.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
                    if failure:
                        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                            finish.finish(["adb", "-s", "test"])
                    else:
                        finish.finish(["adb", "-s", "test"])
                self.assertEqual("poweroff -f || reboot -p" in calls, failure is None)


if __name__ == "__main__":
    unittest.main()
