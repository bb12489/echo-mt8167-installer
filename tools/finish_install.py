"""Flush RAM recovery writes, unmount writable NAND filesystems and request poweroff."""
import argparse
import re
import shlex
import subprocess
import time

from backup_device import capture, storage_mounts


def writable_mounts(table):
    writable = set()
    for line in table.splitlines():
        fields = line.split()
        if len(fields) >= 4 and "rw" in fields[3].split(","):
            target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[1])
            writable.add(target)
    return [target for target in storage_mounts(table) if target in writable]


def finish(adb):
    rec_ver = capture(adb, "shell", "getprop ro.echo.recovery").strip()
    if (capture(adb, "get-state").strip() != b"recovery"
            or capture(adb, "shell", "getprop ro.product.device").strip() not in (b"crumpet", b"doebrite")
            or not rec_ver
            or capture(adb, "shell", "id -u").strip() != b"0"):
        raise ValueError("Echo MT8167 RAM recovery is required for shutdown")
    capture(adb, "shell", "sync")
    table = capture(adb, "exec-out", "cat /proc/mounts").decode()
    for target in writable_mounts(table):
        print(f"Unmounting {target}", flush=True)
        capture(adb, "shell", "umount " + shlex.quote(target))
        current = capture(adb, "exec-out", "cat /proc/mounts").decode()
        if target in writable_mounts(current):
            raise ValueError(f"Writable NAND filesystem remains mounted: {target}")
    capture(adb, "shell", "sync")
    if writable_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
        raise ValueError("Writable NAND filesystems appeared again; shutdown stopped")
    print("Requesting recovery poweroff", flush=True)
    capture(adb, "shell", "poweroff -f || reboot -p")
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        state = subprocess.run(adb + ["get-state"], capture_output=True, timeout=10)
        if state.returncode != 0:
            listing = capture(adb[:1], "devices").decode().splitlines()[1:]
            if not any(line.split() and line.split()[0] == adb[-1] for line in listing):
                print("Poweroff requested; recovery ADB disconnected", flush=True)
                return
        time.sleep(1)
    raise RuntimeError("RAM recovery still responds after the poweroff request; check the device before disconnecting power")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    args = parser.parse_args()
    try:
        finish([args.adb, "-s", args.serial])
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Installation shutdown failed. {error}\n")


if __name__ == "__main__":
    main()
