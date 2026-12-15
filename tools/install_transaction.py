"""Install with verified PC snapshots and rollback to this run's prior state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import uuid
from types import SimpleNamespace

from backup_device import capture, copy_partition, partitions, storage_mounts
import finish_install
import install_bootchain
import install_slot

ROOT = Path(__file__).resolve().parents[1]
BLOCK = 262144
TOOLS = ("crumpet-rollback-mtd", "crumpet-rollback-ubi")
LOCK = "/tmp/crumpet-install-transaction.lock"


class RecoveryCommandError(subprocess.CalledProcessError):
    def __str__(self):
        detail = ((self.stderr or b"") + b"\n" + (self.stdout or b"")).decode(errors="replace").strip()
        command = self.cmd[-1] if isinstance(self.cmd, list) else self.cmd
        return f"Recovery command failed (exit {self.returncode}): {command}. {detail}"


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


class Transaction:
    def __init__(self, args, resume=False):
        self.args = args
        self.adb = [args.adb, "-s", args.serial]
        self.work = args.work.resolve()
        self.locked = False
        self.remote = None
        if resume:
            self.report = json.loads((self.work / "transaction.json").read_text())
            self.board = self.report.get("board")
        else:
            self.work.mkdir(parents=True, exist_ok=False)
            self.report = dict(version=1, state="preparing", token=uuid.uuid4().hex,
                               dirty=[], entries=[], tools={}, adb_serial=args.serial)
            self.save()

    def save(self, **values):
        self.report.update(values)
        temporary = self.work / "transaction.json.tmp"
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(self.report, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self.work / "transaction.json")

    def shell(self, command):
        try:
            return capture(self.adb, "shell", "-T", command).decode().strip()
        except subprocess.CalledProcessError as error:
            raise RecoveryCommandError(error.returncode, error.cmd, output=error.stdout, stderr=error.stderr) from None

    def recovery_status(self, **values):
        # A full host disk must not prevent restoration from existing snapshots.
        try:
            self.save(**values)
        except OSError as error:
            print(f"Could not persist rollback status: {error}", flush=True)

    def event(self, kind, **values):
        record = json.dumps(dict(event=kind, **values))
        try:
            with (self.work / "events.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(record + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as error:
            print(f"Could not persist event log: {error}", flush=True)
        print(record, flush=True)

    def recovery(self):
        device = self.shell("getprop ro.product.device")
        rec_ver = self.shell("getprop ro.echo.recovery")
        if (capture(self.adb, "get-state").strip() != b"recovery"
                or device not in ("crumpet", "doebrite")
                or not rec_ver or self.shell("id -u") != "0"):
            raise ValueError("Rooted Echo MT8167 RAM recovery is required; keep the device powered")
        if self.report.get("board") and device != self.report["board"]:
            raise ValueError("Recovery board differs from this transaction")
        self.board = device

    def acquire(self):
        self.recovery()
        token = self.report["token"]
        if not re.fullmatch(r"[a-f0-9]{32}", token):
            raise ValueError("Invalid transaction token")
        # A retry can reclaim its own lock after an interrupted host process.
        self.shell(f"if mkdir -m 0700 {LOCK} 2>/dev/null; then echo {token} > {LOCK}/owner; "
                   f"else [ \"$(cat {LOCK}/owner)\" = {token} ]; fi")
        self.locked = True
        self.remote = "/tmp/crumpet-transaction." + token
        self.shell(f"mkdir -p {self.remote}; chmod 0700 {self.remote}")

    def close(self):
        if not self.locked:
            return
        try:
            self.shell(f"rm -f {self.remote}/crumpet-rollback-mtd {self.remote}/crumpet-rollback-ubi "
                       f"{self.remote}/block.bin; rmdir {self.remote}; "
                       f"[ \"$(cat {LOCK}/owner)\" = {self.report['token']} ] && "
                       f"rm {LOCK}/owner && rmdir {LOCK}")
        except (OSError, subprocess.SubprocessError):
            pass  # The journal and owner token permit a later recovery retry.

    def identity(self):
        inventory = partitions(capture(self.adb, "exec-out", "cat /proc/mtd").decode())
        item = next(p for p in inventory if p["name"] == "idme_nand")
        data = capture(self.adb, "exec-out", f"cat /dev/mtd/mtd{item['index']}")
        return inventory, hashlib.sha256(data).hexdigest()

    def bind(self):
        self.recovery()
        inventory, identity = self.identity()
        if inventory != self.report["inventory"] or identity != self.report["idme_sha256"]:
            raise ValueError("Physical device or NAND layout differs from this transaction; refusing rollback")

    def upload(self, source, destination, expected):
        if digest(source) != expected:
            raise ValueError("Local rollback input changed: " + source.name)
        subprocess.run(self.adb + ["push", str(source), destination], check=True, timeout=900)
        if self.shell("sha256sum " + shlex.quote(destination)).split()[0] != expected:
            raise ValueError("Rollback upload readback differs")

    def helpers(self, initial=False):
        directory = self.work / "helpers"
        if initial:
            hashes = json.loads((ROOT / "assets/rollback/tools.json").read_text())
            if set(hashes) != set(TOOLS):
                raise ValueError("Invalid rollback tool manifest")
            directory.mkdir()
            for name in TOOLS:
                source = ROOT / "assets/rollback" / name
                if digest(source) != hashes[name] or source.read_bytes()[:4] != b"\x7fELF":
                    raise ValueError("Rollback helper differs: " + name)
                shutil.copyfile(source, directory / name)
            self.save(tools=hashes)
        if set(self.report["tools"]) != set(TOOLS):
            raise ValueError("Missing rollback helpers")
        for name in TOOLS:
            self.upload(directory / name, self.remote + "/" + name, self.report["tools"][name])
            self.shell(f"chmod 0700 {self.remote}/{name}")

    def unmount(self):
        self.shell("sync")
        for target in storage_mounts(capture(self.adb, "exec-out", "cat /proc/mounts").decode()):
            self.shell("umount " + shlex.quote(target))
        self.assert_unmounted()

    def assert_unmounted(self):
        if storage_mounts(capture(self.adb, "exec-out", "cat /proc/mounts").decode()):
            raise ValueError("NAND filesystems must remain unmounted for transaction snapshots/rollback")

    def volume(self, name):
        device = self.shell("readlink -f /dev/crumpet/ubi/" + name)
        if not re.fullmatch(r"/dev/ubi\d+_\d+", device):
            raise ValueError("Missing UBI alias: " + name)
        base = "/sys/class/ubi/" + device.removeprefix("/dev/")
        parent = base.split("_", 1)[0] + "/mtd_num"
        expected_parent = next(p["index"] for p in self.report["inventory"] if p["name"] == "userdata")
        if self.shell("cat " + base + "/name") != name or int(self.shell("cat " + parent)) != expected_parent:
            raise ValueError("Wrong UBI volume identity")
        values = {key: int(self.shell(f"cat {base}/{key}"))
                  for key in ("data_bytes", "reserved_ebs", "usable_eb_size")}
        kind = self.shell("cat " + base + "/type")
        if (kind not in ("static", "dynamic") or values["usable_eb_size"] <= 0
                or not 0 <= values["data_bytes"] <= values["reserved_ebs"] * values["usable_eb_size"]):
            raise ValueError("Unsupported UBI geometry")
        return device, dict(volume_type=kind, reserved_ebs=values["reserved_ebs"],
                            usable_eb_size=values["usable_eb_size"], size=values["data_bytes"])

    def device(self, item):
        if item["kind"] == "mtd":
            current = next(p for p in self.report["inventory"] if p["name"] == item["name"])
            if current["size"] != item["size"] or current["erase_size"] != BLOCK:
                raise ValueError("Raw rollback geometry differs")
            return f"/dev/mtd/mtd{current['index']}"
        device, geometry = self.volume(item["name"])
        if any(geometry[key] != item[key] for key in ("volume_type", "reserved_ebs", "usable_eb_size")):
            raise ValueError("UBI rollback geometry differs")
        return device

    def require_restore_ram(self):
        memory = {key: int(kib) * 1024 for key, kib in re.findall(
            r"^(\w+):[ \t]*(\d+) kB[ \t\r]*$", self.shell("cat /proc/meminfo"), re.MULTILINE)}
        needed = max(e["size"] for e in self.report["entries"] if e["kind"] == "ubi") + 32 * 1024 * 1024
        available = memory.get("MemAvailable", memory.get("MemFree", 0))
        if available < needed:
            raise ValueError(f"Rollback needs {needed} bytes available RAM; recovery reports {available}. No install writes allowed")

    def snapshot(self):
        self.recovery()
        inventory, identity = self.identity()
        active = self.shell("/sbin/crumpet-active-slot.sh")
        if active not in ("a", "b") or active != self.args.expect_active_slot:
            raise ValueError("Active slot differs from installation preview")
        target = "b" if active == "a" else "a"
        board = self.board
        if board == "doebrite":
            import doebrite_bootchain
            boot0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
            boot0_bytes = capture(self.adb, "exec-out", f"cat /dev/mtd/mtd{boot0_entry['index']}")
            if doebrite_bootchain.is_shared_gpt(boot0_bytes):
                raise ValueError(
                    "Doebrite has a legacy shared-slot GPT (boot_b aliases boot_a in the running kernel). "
                    "Run Mode 2 (--bootchain-only), power-cycle into RAM recovery so the kernel reloads "
                    "independent 64 MiB slot offsets, then rerun Mode 1."
                )
        self.save(inventory=inventory, idme_sha256=identity, active=active, target=target, board=board)
        entries = []
        mtd_names = ("brhgptpl_0", "boot_" + target)
        if board != "doebrite":
            mtd_names = ("brhgptpl_0", "tee1", "boot_" + target)
        for name in mtd_names:
            original = next(p for p in inventory if p["name"] == name)
            if name.startswith("boot_") and original["size"] != 15990784:
                raise ValueError("Unexpected physical boot slot size: " + str(original["size"]))
            entries.append(dict(name=name, kind="mtd", size=original["size"],
                                erase_size=original["erase_size"], file=name + ".bin"))
        for name in ("system_" + target,):
            _, geometry = self.volume(name)
            entries.append(dict(name=name, kind="ubi", file=name + ".bin", **geometry))
        self.save(entries=entries)
        self.require_restore_ram()
        if shutil.disk_usage(self.work).free < sum(e["size"] for e in entries) + 64 * 1024 * 1024:
            raise ValueError("Not enough free PC disk space for mandatory rollback snapshots")
        self.helpers(initial=True)
        # Reserve the block scratch file while the PC still has sufficient space.
        (self.work / "restore-block.bin").write_bytes(bytes(BLOCK))
        # Fail before installation if a future raw restore would hit a bad block.
        for item in entries:
            if item["kind"] == "mtd":
                self.shell(f"{self.remote}/crumpet-rollback-mtd check {self.device(item)} 0 {item['size']}")
        mounts = storage_mounts(capture(self.adb, "exec-out", "cat /proc/mounts").decode())
        try:
            self.unmount()
            for item in entries:
                self.bind()
                self.assert_unmounted()
                print(f"Rollback snapshot {item['name']}: {item['size']} bytes", flush=True)
                item["sha256"] = copy_partition(self.adb, self.device(item), item["size"], self.work / item["file"])
                self.save(entries=entries)
        finally:
            for target_mount in reversed(mounts):
                self.shell("/sbin/crumpet-mount.sh mount " + shlex.quote(target_mount))
                if target_mount not in storage_mounts(capture(self.adb, "exec-out", "cat /proc/mounts").decode()):
                    raise ValueError("Could not restore recovery mount after snapshot: " + target_mount)
        self.validate_backups()
        self.save(state="prepared")
        self.event("rollback-snapshots-verified", path=str(self.work))

    def validate_backups(self):
        target = self.report["target"]
        if target not in ("a", "b") or self.report["active"] != ("b" if target == "a" else "a"):
            raise ValueError("Invalid rollback slot binding")
        board = self.report.get("board", "crumpet")
        if board not in ("crumpet", "doebrite"):
            raise ValueError("Invalid rollback board binding")
        expected = {"brhgptpl_0": ("mtd", BLOCK),
                    "boot_" + target: ("mtd", 15990784), "system_" + target: ("ubi", None)}
        if board != "doebrite":
            expected["tee1"] = ("mtd", 5242880)
        entries = self.report["entries"]
        if len(entries) != len(expected) or {e["name"] for e in entries} != set(expected):
            raise ValueError("Incomplete rollback snapshot inventory")
        for item in entries:
            kind, size = expected[item["name"]]
            if item["kind"] != kind or (size is not None and item["size"] != size) or item["size"] < 0:
                raise ValueError("Invalid rollback snapshot geometry")
            if item["file"] != item["name"] + ".bin":
                raise ValueError("Invalid rollback snapshot filename")
            source = self.work / item["file"]
            if source.stat().st_size != item["size"] or digest(source) != item["sha256"]:
                raise ValueError("Rollback snapshot is incomplete or changed: " + item["name"])

    def dirty(self, group):
        self.save(dirty=sorted(set(self.report["dirty"]) | {group}), state="installing")

    def record_staging(self, path):
        self.save(staging=sorted(set(self.report.get("staging", [])) | {path}))

    def cleanup_staging(self):
        paths = self.report.get("staging", [])
        for path in paths:
            if not re.fullmatch(r"(?:/tmp/crumpet-slot|/data/\.crumpet-slot)\.[A-Za-z0-9]{8}", path):
                raise ValueError("Unexpected transaction staging path")
        if any(path.startswith("/data/") for path in paths):
            install_slot.mount_userdata(self.shell)
        mounts = capture(self.adb, "exec-out", "cat /proc/mounts").decode()
        for path in paths:
            mounted = any(len(fields) >= 3 and fields[1] == path and fields[2] == "tmpfs"
                          for fields in (line.split() for line in mounts.splitlines()))
            unmount = "umount " + path + "; " if mounted else ""
            self.shell(f"set -e; [ ! -L {path} ]; if [ -d {path} ]; then "
                       f"rm -f {path}/boot.img {path}/system.img; {unmount}rmdir {path}; fi")
        slot_lock = "/tmp/crumpet-slot-install.lock"
        self.shell(f"if [ -f {slot_lock}/owner ] && "
                   f"[ \"$(cat {slot_lock}/owner)\" = {self.report['token']} ]; then "
                   f"rm {slot_lock}/owner && rmdir {slot_lock}; fi")

    def restore_selection(self):
        original = self.report["active"]
        if self.shell("/sbin/crumpet-active-slot.sh") != original:
            self.bind()
            misc = next(p for p in self.report["inventory"] if p["name"] == "misc")
            self.shell(f"{self.remote}/crumpet-rollback-mtd bcb-select /dev/mtd/mtd{misc['index']} {original}")
        if self.shell("/sbin/crumpet-active-slot.sh") != original:
            raise ValueError("Original slot selection could not be restored")
        self.event("rollback-selection-verified", active_slot=original, counters_restored=False)

    def activate_slot(self):
        self.bind()
        if self.shell("/sbin/crumpet-active-slot.sh") != self.report["active"]:
            raise ValueError("Active slot changed before activation")
        misc = next(p for p in self.report["inventory"] if p["name"] == "misc")
        misc_device = f"/dev/mtd/mtd{misc['index']}"
        helper = f"{self.remote}/crumpet-rollback-mtd"
        if self.report.get("board") == "doebrite":
            import doebrite_bootchain
            print(doebrite_bootchain.activate_slot_stable(
                self.shell, helper, misc_device, self.report["target"]), flush=True)
        else:
            print(self.shell(f"{helper} bcb-activate "
                             f"{misc_device} {self.report['target']}"), flush=True)
        if self.shell("/sbin/crumpet-active-slot.sh") != self.report["target"]:
            raise ValueError("Target slot was not activated")

    def remote_digest(self, device):
        return self.shell("sha256sum " + shlex.quote(device)).split()[0]

    def restore_raw(self, item, device):
        original = (self.work / item["file"]).read_bytes()
        offsets = list(range(0, len(original), BLOCK))
        for offset in offsets:
            remote_block = self.remote + "/block.bin"
            block = original[offset:offset + BLOCK]
            checksum = hashlib.sha256(block).hexdigest()
            unchanged = False
            try:
                self.shell(f"{self.remote}/crumpet-rollback-mtd read {device} {offset} {BLOCK} {remote_block}")
                unchanged = self.remote_digest(remote_block) == checksum
            except subprocess.SubprocessError:
                unchanged = False  # An unreadable block must be erased and restored.
            if unchanged:
                continue
            self.bind()
            source = self.work / "restore-block.bin"
            with source.open("r+b") as output:
                output.write(block)
                output.flush()
                os.fsync(output.fileno())
            self.upload(source, remote_block, checksum)
            self.shell(f"{self.remote}/crumpet-rollback-mtd write {device} {offset} {remote_block}")

    def item_digest(self, item, device):
        if item["kind"] == "mtd":
            remote = self.remote + "/verify.bin"
            self.shell(f"{self.remote}/crumpet-rollback-mtd read {device} 0 {item['size']} {remote}")
            return self.shell("sha256sum " + shlex.quote(remote)).split()[0]
        return self.remote_digest(device)

    def restore_item(self, item):
        self.bind()
        device = self.device(item)
        try:
            unchanged = self.item_digest(item, device) == item["sha256"]
        except subprocess.CalledProcessError:
            unchanged = False  # An interrupted update may reject reads.
        if not unchanged:
            if item["kind"] == "mtd":
                self.restore_raw(item, device)
            else:
                with install_slot.staging_directory(self.shell, item["size"], "system.img", False) as scratch:
                    image = scratch + "/system.img"
                    self.upload(self.work / item["file"], image, item["sha256"])
                    self.bind()
                    # The native UBI helper refuses to remove an in-use ubiblock.
                    try:
                        self.shell(f"{self.remote}/crumpet-rollback-ubi restore {device} {image}")
                    except subprocess.CalledProcessError as error:
                        # A post-write device-node failure must not hide a fully
                        # verified restore, but bytes and UBI state must all match.
                        base = "/sys/class/ubi/" + device.removeprefix("/dev/")
                        if (self.remote_digest(device) != item["sha256"] or
                                self.shell(f"cat {base}/upd_marker") != "0" or
                                self.shell(f"cat {base}/corrupted") != "0"):
                            raise
                        self.shell(f"{self.remote}/crumpet-rollback-ubi block {device}")
                        self.event("rollback-helper-warning", region=item["name"], message=str(error),
                                   data_and_ubi_state_verified=True)
        if self.item_digest(item, device) != item["sha256"]:
            raise ValueError("Rollback readback differs: " + item["name"])
        self.event("rollback-verified", region=item["name"], unchanged=unchanged)

    def rollback(self):
        if not self.report["dirty"]:
            self.recovery_status(state="aborted-before-writes")
            return
        self.recovery_status(state="rolling-back")
        self.bind()
        self.validate_backups()  # Verify every source before any restore writes.
        self.helpers()
        errors = []
        for label, action in (("staging cleanup", self.cleanup_staging), ("unmount", self.unmount)):
            try:
                action()
            except BaseException as error:
                errors.append(label + ": " + str(error))
        target = self.report["target"]
        entries = {e["name"]: e for e in self.report["entries"]}
        order = [name for name in ("boot_" + target, "system_" + target, "tee1", "brhgptpl_0")
                 if name in entries]
        if "slot" in self.report["dirty"]:
            try:
                self.restore_selection()
            except BaseException as error:
                errors.append("slot selection: " + str(error))
        for name in order:
            group = "bootchain" if name in ("tee1", "brhgptpl_0") else "slot"
            if group not in self.report["dirty"]:
                continue
            try:
                self.restore_item(entries[name])
            except BaseException as error:
                errors.append(name + ": " + str(error))
        if errors:
            self.recovery_status(state="rollback-required", rollback_errors=errors)
            raise RuntimeError("ROLLBACK INCOMPLETE; keep RAM recovery powered. " + "; ".join(errors))
        self.shell("sync")
        if self.shell("/sbin/crumpet-active-slot.sh") != self.report["active"]:
            self.recovery_status(state="rollback-required")
            raise RuntimeError("Rollback active slot differs")
        self.recovery_status(state="rolled-back", rollback_errors=[], rollback_error=None)
        self.event("rollback-complete", active_slot=self.report["active"], reboot=False)


def run(args, adb_public_key=None):
    for name in install_slot.FILES:
        if not (args.images / name).is_file():
            raise ValueError("Missing image: " + name)
    files = install_slot.provisions(args.config, adb_public_key)
    transaction = Transaction(args)
    try:
        transaction.acquire()
        transaction.snapshot()
        transaction.dirty("bootchain")
        if transaction.report.get("board") == "doebrite":
            import doebrite_bootchain
            doebrite_bootchain.install(SimpleNamespace(
                adb=args.adb, serial=args.serial,
                work=args.work / "bootchain", ensure=True, execute=True, yes=True,
                helper=transaction.remote + "/crumpet-rollback-mtd",
            ))
        else:
            install_bootchain.install(SimpleNamespace(
                adb=args.adb, serial=args.serial,
                work=args.work / "bootchain", dummy_meid=True, ensure=True, execute=True, yes=True,
                button_fastboot=True,
                donor_dir=getattr(args, "donor_dir", None),
                donor_ota=getattr(args, "donor_ota", None),
                download_donor=bool(getattr(args, "download_donor", False)),
            ))
        transaction.bind()
        transaction.dirty("slot")
        args.transaction_token = transaction.report["token"]
        install_slot.install(args, files, record=transaction.record_staging, activate=False, bind=transaction.bind)
        transaction.activate_slot()
        finish_install.finish(transaction.adb)
    except BaseException as original:
        transaction.recovery_status(error=str(original))
        try:
            transaction.rollback()
        except BaseException as rollback_error:
            transaction.recovery_status(state="rollback-required", rollback_error=str(rollback_error))
            raise RuntimeError(f"Installation failed: {original}. Automatic rollback could not complete: {rollback_error}. "
                               f"Keep RAM recovery powered; retry --rollback --work {transaction.work}") from original
        raise RuntimeError(f"Installation failed: {original}. State before this run restored; "
                           f"RAM recovery remains running. Journal: {transaction.work}") from original
    finally:
        transaction.close()
    # Poweroff has already been confirmed; do not attempt rollback on a local journal error.
    try:
        transaction.save(state="committed")
    except OSError as persist_error:
        raise RuntimeError(
            f"Installation succeeded and recovery poweroff was confirmed, "
            f"but persisting transaction.json failed: {persist_error}"
        ) from persist_error
    transaction.event("installation-complete", rollback_snapshot=str(transaction.work))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--images", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--adb-public-key", type=Path, help="public ADB key for this run when the JSON key field is empty")
    parser.add_argument("--expect-active-slot", choices=("a", "b"))
    parser.add_argument("--work", type=Path, required=True, help="private transaction snapshot on the PC")
    parser.add_argument("--donor-dir", type=Path, help="directory containing verified NS6548 donor files")
    parser.add_argument("--donor-ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA .bin/.zip")
    parser.add_argument("--download-donor", action="store_true",
                        help="download required NS6548 donor byte ranges (~2.2 MiB) from Amazon's official OTA URL")
    parser.add_argument("--rollback", action="store_true", help="retry restoration from an existing snapshot")
    args = parser.parse_args()
    try:
        if args.rollback:
            transaction = Transaction(args, resume=True)
            try:
                transaction.acquire()
                transaction.rollback()
            finally:
                transaction.close()
        else:
            if args.images is None or args.expect_active_slot is None:
                parser.error("installation requires --images and --expect-active-slot")
            run(args, args.adb_public_key)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
