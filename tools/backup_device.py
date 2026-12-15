"""Back up every visible NAND partition to the PC before installation."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess

# Doebrite Chain-B GPT maps boot_a/boot_b to 64 MiB logical slots that overlap
# other partitions. Only the first 15,990,784 physical bytes of each slot are
# ever read or written; clamp the inventory so snapshots never exceed them.
BOOT_SLOT_PHYSICAL_SIZE = 15990784
BOOT_SLOT_CHAINB_SIZE = 67108864
MTD_READ_BLOCK = 262144


def capture(adb, *parts):
    return subprocess.run(adb + list(parts), check=True, capture_output=True, timeout=900).stdout


def partitions(table):
    result = []
    for line in table.splitlines():
        if not line.strip() or line.startswith("dev:"):
            continue
        match = re.fullmatch(r'mtd(\d+): ([0-9a-fA-F]+) ([0-9a-fA-F]+) "([^"]+)"', line)
        if not match:
            raise ValueError("Invalid /proc/mtd entry")
        index, size, erase, name = match.groups()
        size, erase = int(size, 16), int(erase, 16)
        if size <= 0 or erase <= 0 or size % erase:
            raise ValueError("Invalid MTD geometry")
        raw_size = size
        if name in ("boot_a", "boot_b") and size > BOOT_SLOT_PHYSICAL_SIZE:
            if size != BOOT_SLOT_CHAINB_SIZE or BOOT_SLOT_PHYSICAL_SIZE % erase:
                raise ValueError(f"Unsupported {name} MTD size: {size:#x} (expected {BOOT_SLOT_PHYSICAL_SIZE:#x} or {BOOT_SLOT_CHAINB_SIZE:#x})")
            size = BOOT_SLOT_PHYSICAL_SIZE
        entry = dict(index=int(index), name=name, size=size, erase_size=erase)
        if raw_size != size:
            entry["raw_size"] = raw_size
        result.append(entry)
    if (not result or len({p["index"] for p in result}) != len(result)
            or len({p["name"] for p in result}) != len(result)):
        raise ValueError("Missing or ambiguous MTD inventory")
    if not {"idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b", "persist", "userdata", "misc"} <= {p["name"] for p in result}:
        raise ValueError("Required Echo MT8167 partitions are missing")
    return result


def storage_mounts(table):
    result = []
    for line in table.splitlines():
        fields = line.split()
        if len(fields) < 3:
            raise ValueError("Invalid /proc/mounts entry")
        source, target, filesystem = fields[:3]
        if filesystem in ("ubifs", "squashfs", "jffs2", "yaffs2") or source.startswith(("/dev/mtd", "/dev/ubi", "/dev/block/ubi", "/dev/crumpet/")):
            target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), target)
            if target == "/":
                raise ValueError("Backup requires RAM recovery with NAND root unmounted")
            result.append(target)
    return sorted(set(result), key=lambda path: path.count("/"), reverse=True)


def copy_partition(adb, device, size, destination):
    partial = destination.with_suffix(destination.suffix + ".partial")
    bounded_mtd = (device.startswith("/dev/mtd/") and size % MTD_READ_BLOCK == 0)
    if bounded_mtd:
        count = size // MTD_READ_BLOCK
        read_cmd = (f"dd if={shlex.quote(device)} bs={MTD_READ_BLOCK} count={count} 2>/dev/null")
        command = adb + ["exec-out", "sh -c " + shlex.quote(read_cmd)]
    else:
        command = adb + ["exec-out", "cat", device]
    with partial.open("xb") as output:
        subprocess.run(command, stdout=output,
                       stderr=subprocess.PIPE, check=True, timeout=900)
    if partial.stat().st_size != size:
        raise ValueError(f"Short NAND read from {device}")
    digest = hashlib.sha256()
    with partial.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    if bounded_mtd:
        expected = capture(adb, "shell", "-T", read_cmd + " | sha256sum").decode().split()
    else:
        expected = capture(adb, "exec-out", "sha256sum " + shlex.quote(device)).decode().split()
    if not expected or expected[0] != digest.hexdigest():
        raise ValueError(f"Independent NAND read differs for {device}")
    partial.replace(destination)
    return digest.hexdigest()


def _has_recovery_version(adb):
    return bool(capture(adb, "shell", "getprop ro.echo.recovery").strip())


def _primary_storage_mounts(table):
    """Return unique storage mount targets skipping duplicate bind-mounts of the same source."""
    seen_sources = set()
    targets = []
    for line in table.splitlines():
        fields = line.split()
        if len(fields) < 3:
            raise ValueError("Invalid /proc/mounts entry")
        source, target, filesystem = fields[:3]
        if filesystem in ("ubifs", "squashfs", "jffs2", "yaffs2") or source.startswith(("/dev/mtd", "/dev/ubi", "/dev/block/ubi", "/dev/crumpet/")):
            target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), target)
            if target == "/":
                raise ValueError("Backup requires RAM recovery with NAND root unmounted")
            if source not in seen_sources:
                seen_sources.add(source)
                targets.append(target)
    return sorted(set(targets), key=lambda path: path.count("/"), reverse=True)


def _mount_cmd(action, target):
    q = shlex.quote(target)
    if action == "unmount":
        return f"if [ -x /sbin/crumpet-mount.sh ]; then /sbin/crumpet-mount.sh unmount {q}; else umount {q}; fi"
    return f"if [ -x /sbin/crumpet-mount.sh ]; then /sbin/crumpet-mount.sh mount {q}; else mount {q}; fi"


def backup(args):
    adb = [args.adb, "-s", args.serial]
    if (capture(adb, "get-state").strip() != b"recovery"
            or capture(adb, "shell", "getprop ro.product.device").strip() not in (b"crumpet", b"doebrite")
            or not _has_recovery_version(adb)
            or capture(adb, "shell", "id -u").strip() != b"0"):
        raise ValueError("A single rooted Echo MT8167 RAM recovery connection is required")
    table = capture(adb, "exec-out", "cat /proc/mtd").decode()
    inventory = partitions(table)
    identity_device = next(f'/dev/mtd/mtd{p["index"]}' for p in inventory if p["name"] == "idme_nand")
    identity = capture(adb, "exec-out", "cat " + identity_device)
    identity_hash = hashlib.sha256(identity).hexdigest()
    required = sum(p["size"] for p in inventory)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(output.parent).free < required + 64 * 1024 * 1024:
        raise ValueError(f"Backup needs at least {required + 64 * 1024 * 1024} free bytes on the PC")
    output.mkdir(exist_ok=False)
    report = dict(state="incomplete", created_utc=datetime.now(timezone.utc).isoformat(),
                  adb_serial=args.serial, idme_sha256=identity_hash, partition_bytes=required,
                  format="ECC-corrected MTD main data, physical offsets preserved",
                  coverage="every partition in /proc/mtd, including both slots and userdata",
                  includes_oob=False, includes_unexposed_bbt_tail=False, partitions=[])
    (output / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    unmounted = []
    try:
        (output / "proc-mtd.txt").write_text(table)
        for name, command in (("mounts-before.txt", "cat /proc/mounts"),
                              ("properties.txt", "getprop"), ("kernel.txt", "uname -a"),
                              ("kernel-log-before.txt", "dmesg")):
            (output / name).write_bytes(capture(adb, "exec-out", command))
        (output / "recovery.dtb").write_bytes(capture(adb, "exec-out", "cat /sys/firmware/fdt"))
        capture(adb, "shell", "command -v sha256sum; sync")
        try:
            mounts_before = (output / "mounts-before.txt").read_text()
            primary_mounts = set(_primary_storage_mounts(mounts_before))
            for target in storage_mounts(mounts_before):
                if target in primary_mounts:
                    unmounted.append(target)
                capture(adb, "shell", _mount_cmd("unmount", target))
                if target in storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                    raise ValueError(f"Could not unmount {target}; backup stopped before installation")
            for item in inventory:
                if storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                    raise ValueError("NAND was mounted again during backup")
                if capture(adb, "exec-out", "cat " + identity_device) != identity:
                    raise ValueError("Physical device changed during backup")
                device = f'/dev/mtd/mtd{item["index"]}'
                label = re.sub(r"[^A-Za-z0-9_.-]", "_", item["name"])
                filename = f'mtd{item["index"]}-{label}.bin'
                print(f'Backing up {item["name"]}: {item["size"]} bytes', flush=True)
                digest = copy_partition(adb, device, item["size"], output / filename)
                sysfs = f'/sys/class/mtd/mtd{item["index"]}'
                geometry = capture(adb, "exec-out", f'for n in size erasesize writesize oobsize bad_blocks ecc_failures corrected_bits bbtblocks; do if [ -r {sysfs}/$n ]; then echo "$n=$(cat {sysfs}/$n)"; fi; done').decode()
                report["partitions"].append(dict(item, file=filename, sha256=digest, sysfs=geometry))
                print(f'Verified {item["name"]}', flush=True)
            if capture(adb, "exec-out", "cat /proc/mtd").decode() != table:
                raise ValueError("MTD layout changed during backup")
            if storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                raise ValueError("NAND was mounted again during backup")
            (output / "kernel-log-after.txt").write_bytes(capture(adb, "exec-out", "dmesg"))
        finally:
            restore_errors = []
            for target in reversed(unmounted):
                try:
                    capture(adb, "shell", _mount_cmd("mount", target))
                    if target not in storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                        raise ValueError("mount not restored")
                except Exception as error:
                    restore_errors.append(f"{target}: {error}")
            if restore_errors:
                raise RuntimeError("Could not restore recovery mounts: " + "; ".join(restore_errors))
        (output / "SHA256SUMS").write_text("".join(f'{p["sha256"]}  {p["file"]}\n' for p in report["partitions"]))
        report["state"] = "complete"
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        (output / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Partition backup completed: {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--output", required=True, type=Path, help="new private backup directory on the PC")
    args = parser.parse_args()
    try:
        backup(args)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Backup failed; installation must remain stopped. {error}\n")


if __name__ == "__main__":
    main()
