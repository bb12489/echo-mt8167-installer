"""Build and install FireOS Root-ADB (USB + WLAN) by patching the Dot's own Boot/System.

No Amazon binaries or external downloads are needed for the Root-ADB overlay:
all OEM files (kernel+DTB from boot_<slot>, plus sbin/adbd, init.rc, sepolicy,
init.usb.rc, and init.mt8167.usb.rc from read-only system_<slot>) are read
directly from the connected Echo MT8167 Dot in RAM recovery, verified, patched locally
in Python, and written back only to boot_<target> with verified readback and
automatic rollback protection. system_<slot> and userdata stay untouched.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Optional, Tuple

from backup_device import capture, copy_partition, partitions, storage_mounts
import build_crumpet_fastboot as boot_util
import finish_install
import install_bootchain
import sepolicy_patch

ROOT = Path(__file__).resolve().parents[1]
ASSETS_DIR = ROOT / "assets/root-adb"
ROLLBACK_DIR = ROOT / "assets/rollback"
BLOCK = 0x40000
BOOT_MAX_SIZE = 0xF40000
RAMDISK_MAX_SIZE = 0x400000
# Shared device-wide lock with install_transaction.py so concurrent runs cannot interleave.
LOCK = "/tmp/crumpet-install-transaction.lock"

REQUIRED_SYSTEM_FILES = (
    "sbin/adbd",
    "init.rc",
    "sepolicy",
    "init.usb.rc",
    "init.mt8167.usb.rc",
)

USB_STUB = b"# USB Root-ADB is configured by /sbin/root-adb/init.root-adb.rc\n"

INIT_SCRIPT = b"""#!/bin/busybox sh
# FireOS Root-ADB RAM-overlay init; keeps system volume read-only and untouched.
set -eu
BB=/bin/busybox
export PATH=/bin
umask 077
rescue() {
    trap - EXIT
    echo CRUMPET_ROOT_ADB_START_FAILED >/dev/console
    while :; do "$BB" sh </dev/console >/dev/console 2>&1 || true; "$BB" sleep 1; done
}
trap rescue EXIT
for dir in proc sys dev run state newroot; do "$BB" mkdir -p "/$dir"; done
"$BB" mount -t proc -o nosuid,nodev,noexec proc /proc
"$BB" mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
"$BB" mount -t devtmpfs -o nosuid devtmpfs /dev || "$BB" mount -t tmpfs -o mode=0755,nosuid tmpfs /dev
[ -c /dev/null ] || "$BB" mknod -m 666 /dev/null c 1 3
[ -c /dev/console ] || "$BB" mknod -m 600 /dev/console c 5 1
"$BB" mdev -s
"$BB" mount -t tmpfs -o nosuid,nodev,mode=0755 tmpfs /run
exec </dev/null >/dev/console 2>&1
echo CRUMPET_ROOT_ADB_START
slot=
for arg in $("$BB" cat /proc/cmdline); do
    case "$arg" in androidboot.slot_suffix=_a) slot=a;; androidboot.slot_suffix=_b) slot=b;; esac
done
case "$slot" in a|b) ;; *) exit 1;; esac
system=
state=
for name in /sys/class/ubi/ubi*_*/name; do
    value=$("$BB" cat "$name")
    node=${name%/name}; node=${node##*/}
    case "$value" in
        "system_$slot") [ -z "$system" ]; system=$node;;
        userdata) [ -z "$state" ]; state=$node;;
    esac
done
[ -n "$system" ] && [ -n "$state" ]
[ -b "/dev/ubiblock${system#ubi}" ]
"$BB" mount -t squashfs -o ro "/dev/ubiblock${system#ubi}" /newroot
/bin/busybox sh /root-adb/install-overlay.sh
for dir in proc sys dev; do
    "$BB" mount --move "/$dir" "/newroot/$dir"
done
"$BB" umount /newroot/sys
"$BB" umount /newroot/proc
trap - EXIT
exec "$BB" switch_root /newroot /init
"""

INSTALL_OVERLAY_SH = b"""#!/bin/busybox sh
# RAM-only file overlays; the original system volume stays read-only.
set -eu
BB=/bin/busybox
if ! (cd /newroot && "$BB" sha256sum -c /root-adb/checksums); then
    echo ROOT_ADB_SYSTEM_PROFILE_MISMATCH
    exit 0
fi
"$BB" mkdir /root-adb-sbin-original
"$BB" cp -a /newroot/sbin/. /root-adb-sbin-original/
# This trusted executable RAM mount must allow SELinux domain transitions;
# MNT_NOSUID would reject Init -> su even with the explicit policy permission.
"$BB" mount -t ramfs -o mode=0755,nodev ramfs /newroot/sbin
"$BB" cp -a /root-adb-sbin-original/. /newroot/sbin/
"$BB" mkdir -m 0700 /newroot/sbin/root-adb
"$BB" cp /bin/busybox /newroot/sbin/root-adb/busybox
"$BB" chmod 0755 /newroot/sbin/root-adb/busybox
"$BB" cp /root-adb/adbd-root /newroot/sbin/adbd
for name in seed-adb.sh host-adb.pub init.root-adb.rc init.rc sepolicy init.usb.rc init.mt8167.usb.rc; do
    [ ! -f "/root-adb/$name" ] || "$BB" cp -p "/root-adb/$name" /newroot/sbin/root-adb/
done
for name in init.rc sepolicy init.usb.rc init.mt8167.usb.rc; do
    [ -f "/root-adb/$name" ] || continue
    mode=$("$BB" stat -c %a "/newroot/$name")
    owner=$("$BB" stat -c %u:%g "/newroot/$name")
    "$BB" chmod "$mode" "/newroot/sbin/root-adb/$name"
    "$BB" chown "$owner" "/newroot/sbin/root-adb/$name"
    "$BB" mount -o bind "/newroot/sbin/root-adb/$name" "/newroot/$name"
done
echo ROOT_ADB_RAM_OVERLAY_READY
"""

SEED_ADB_SH = b"""#!/sbin/root-adb/busybox sh
set -eu
BB=/sbin/root-adb/busybox
umask 077
for name in /data /data/misc /data/misc/adb /data/misc/adb/adb_keys; do
    [ ! -L "$name" ] || exit 1
done
"$BB" mkdir -p /data/misc/adb
keys=/data/misc/adb/adb_keys
if [ ! -e "$keys" ]; then : >"$keys"; fi
[ -f "$keys" ]
if ! "$BB" grep -q -F -x -f /sbin/root-adb/host-adb.pub "$keys"; then
    printf '\\n' >>"$keys"
    "$BB" cat /sbin/root-adb/host-adb.pub >>"$keys"
fi
"$BB" chown 1000:2000 /data/misc/adb "$keys"
"$BB" chmod 2750 /data/misc/adb
"$BB" chmod 0640 "$keys"
"$BB" sync
echo ROOT_ADB_HOST_KEY_READY
# Wait for functionfs mount before starting adbd; ADB key auth remains enabled.
[ -e /dev/usb-ffs/adb/ep0 ]
/system/bin/setprop crp.root_adb.keys_ready 1
"""


def _make_init_root_adb_rc(enable_wlan: bool) -> bytes:
    tcp_port = "5555" if enable_wlan else "-1"
    return (
        "# The daemon and its children use the policy's existing privileged su domain.\n"
        "service adbd /sbin/adbd --root_seclabel=u:r:su:s0 --device_banner=device\n"
        "    class core\n"
        "    user root\n"
        "    group root shell system log input adb inet net_bt net_bt_admin sdcard_r sdcard_rw\n"
        "    socket adbd stream 0660 system system\n"
        "    disabled\n"
        "    seclabel u:r:su:s0\n"
        "\n"
        "on post-fs-data\n"
        "    restorecon /sbin/adbd\n"
        "    mkdir /dev/usb-ffs 0770 shell shell\n"
        "    mkdir /dev/usb-ffs/adb 0770 shell shell\n"
        "    restorecon_recursive /dev/usb-ffs\n"
        "    mount functionfs adb /dev/usb-ffs/adb uid=2000,gid=2000\n"
        f"    setprop service.adb.tcp.port {tcp_port}\n"
        "    setprop service.adb.root 1\n"
        "    setprop sys.usb.configfs 0\n"
        "    setprop sys.usb.ffs.ready 0\n"
        "    write /sys/devices/platform/mt_usb/cmode 1\n"
        "    write /sys/class/android_usb/android0/enable 0\n"
        "    write /sys/class/android_usb/android0/idVendor 18d1\n"
        "    write /sys/class/android_usb/android0/idProduct d001\n"
        "    write /sys/class/android_usb/android0/iManufacturer Amazon\n"
        "    write /sys/class/android_usb/android0/iProduct RootADB\n"
        "    write /sys/class/android_usb/android0/iSerial ${ro.serialno}\n"
        "    write /sys/class/android_usb/android0/f_ffs/aliases adb\n"
        "    write /sys/class/android_usb/android0/functions adb\n"
        "    setprop sys.usb.config adb\n"
        "    exec u:r:su:s0 root root -- /sbin/root-adb/busybox sh /sbin/root-adb/seed-adb.sh\n"
        "\n"
        "on property:crp.root_adb.keys_ready=1\n"
        "    restorecon_recursive /data/misc/adb\n"
        "    start adbd\n"
        "\n"
        "on property:sys.usb.ffs.ready=1\n"
        "    write /sys/class/android_usb/android0/enable 1\n"
        "    setprop sys.usb.state adb\n"
    ).encode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_assets(assets_dir: Path = ASSETS_DIR) -> Tuple[Dict[str, Any], bytes, bytes]:
    manifest = json.loads((assets_dir / "manifest.json").read_text(encoding="utf-8"))
    shim = (assets_dir / "slot-entry.bin").read_bytes()
    busybox = (assets_dir / "busybox").read_bytes()
    if sha(shim) != manifest["slot_entry_sha256"]:
        raise ValueError("assets/root-adb/slot-entry.bin SHA-256 mismatch")
    if sha(busybox) != manifest["busybox_sha256"]:
        raise ValueError("assets/root-adb/busybox SHA-256 mismatch")
    if busybox[:4] != b"\x7fELF":
        raise ValueError("assets/root-adb/busybox is not an ELF binary")
    return manifest, shim, busybox


def validate_adb_public_key(raw: bytes) -> bytes:
    text = raw.decode("ascii").strip()
    if not text or "\n" in text or "\r" in text:
        raise ValueError("ADB public key must be a single non-empty ASCII line")
    if "PRIVATE" in text.upper():
        raise ValueError("Refusing private key file; pass the public adbkey.pub file")
    parts = text.split()
    if not parts or len(parts[0]) < 600:
        raise ValueError("Invalid Android ADB public key (expected RSA adbkey.pub)")
    return (text + "\n").encode("ascii")


def patch_adbd(original: bytes, manifest: Dict[str, Any]) -> Tuple[bytes, str]:
    src_hash = sha(original)
    for spec in manifest.get("adbd_patches", []):
        if spec["source_sha256"] != src_hash:
            continue
        off = int(spec["offset"])
        expected = bytes.fromhex(spec["expected_hex"])
        replacement = bytes.fromhex(spec["replacement_hex"])
        if len(expected) != len(replacement) or original[off:off + len(expected)] != expected:
            raise ValueError(f"adbd bytes at 0x{off:x} do not match expected profile {spec['name']}")
        patched = bytearray(original)
        patched[off:off + len(replacement)] = replacement
        result = bytes(patched)
        if sha(result) != spec["patched_sha256"]:
            raise ValueError(f"patched adbd SHA-256 mismatch for profile {spec['name']}")
        return result, spec["name"]
    raise ValueError(f"Unsupported sbin/adbd binary (sha256={src_hash}); refusing unqualified binary patch")


def build_root_adb_boot_image(
    source_boot: bytes,
    system_files: Dict[str, bytes],
    host_adb_pub: bytes,
    *,
    enable_wlan: bool = True,
    assets_dir: Path = ASSETS_DIR,
) -> Tuple[bytes, Dict[str, Any]]:
    """Build a verified Root-ADB Android boot image from the device's own boot & system files."""
    manifest, shim, busybox = load_assets(assets_dir)
    pub_key = validate_adb_public_key(host_adb_pub)
    for req in REQUIRED_SYSTEM_FILES:
        if req not in system_files:
            raise ValueError(f"Missing required system file: {req}")

    if len(source_boot) < 4096 or source_boot[:8] != b"ANDROID!":
        raise ValueError("Source boot partition does not start with ANDROID! header")
    (k_size,) = struct.unpack_from("<I", source_boot, 8)
    (page,) = struct.unpack_from("<I", source_boot, 36)
    if page != 2048 or k_size < 512 or page + k_size > len(source_boot):
        raise ValueError(f"Unsupported Android boot geometry (page={page}, kernel_size={k_size})")
    if source_boot[page:page + 4] != bytes.fromhex("88168858"):
        raise ValueError("Source boot kernel is missing MTK 0x58881688 header")

    # Idempotently strip our own 4096-byte slot-entry shim if already patched.
    already_shimmed = False
    if k_size > 512 + 4096:
        prior = bytearray(source_boot[page + 512:page + 512 + len(shim)])
        if len(prior) == len(shim):
            prior[0x2C:0x30] = shim[0x2C:0x30]
            if bytes(prior) == shim:
                already_shimmed = True
    kernel = source_boot[page + 512 + (4096 if already_shimmed else 0):page + k_size]

    wrapped = bytearray(shim.ljust(4096, b"\0") + kernel)
    struct.pack_into("<I", wrapped, 0x2C, len(wrapped))
    mtk = bytearray(source_boot[page:page + 512])
    struct.pack_into("<I", mtk, 4, len(wrapped))
    kernel_section = bytes(mtk) + bytes(wrapped)

    patched_adbd, adbd_profile = patch_adbd(system_files["sbin/adbd"], manifest)
    patched_sepolicy = sepolicy_patch.patch_sepolicy(system_files["sepolicy"])
    original_init_rc = system_files["init.rc"]
    if b"init.root-adb.rc" in original_init_rc:
        raise ValueError("system init.rc already imports init.root-adb.rc")
    overlay_init_rc = original_init_rc + b"\nimport /sbin/root-adb/init.root-adb.rc\n"

    checksums = "".join(
        f"{sha(system_files[name])}  {name}\n" for name in REQUIRED_SYSTEM_FILES
    ).encode("ascii")

    files = {
        "root-adb/adbd-root": (patched_adbd, 0o100750),
        "root-adb/sepolicy": (patched_sepolicy, 0o100600),
        "root-adb/init.rc": (overlay_init_rc, 0o100640),
        "root-adb/init.root-adb.rc": (_make_init_root_adb_rc(enable_wlan), 0o100600),
        "root-adb/host-adb.pub": (pub_key, 0o100600),
        "root-adb/install-overlay.sh": (INSTALL_OVERLAY_SH, 0o100700),
        "root-adb/seed-adb.sh": (SEED_ADB_SH, 0o100700),
        "bin/busybox": (busybox, 0o100755),
        "root-adb/init.usb.rc": (USB_STUB, 0o100640),
        "root-adb/init.mt8167.usb.rc": (USB_STUB, 0o100640),
        "root-adb/checksums": (checksums, 0o100600),
        "init": (INIT_SCRIPT, 0o100755),
    }

    directories = ("bin", "dev", "proc", "sys", "run", "state", "newroot", "root-adb")
    cpio = b"".join(boot_util.newc_record(d, b"", 0o40755) for d in directories)
    for name, (value, mode) in files.items():
        cpio += boot_util.newc_record(name, value, mode)
    cpio += boot_util.newc_record("TRAILER!!!", b"", 0)
    ramdisk = gzip.compress(cpio, mtime=0)

    align = lambda n: ((n + page - 1) // page) * page
    image = bytearray(source_boot[:page])
    struct.pack_into("<I", image, 8, len(kernel_section))
    struct.pack_into("<I", image, 16, len(ramdisk))
    struct.pack_into("<I", image, 24, 0)
    board_name = b"USB+WLAN-RootADB" if enable_wlan else b"USB-RootADB"
    image[48:64] = board_name.ljust(16, b"\0")
    image += kernel_section.ljust(align(len(kernel_section)), b"\0")
    image += ramdisk.ljust(align(len(ramdisk)), b"\0")
    image[576:608] = boot_util.android_id(image) + bytes(12)
    result = bytes(image)
    if len(result) > BOOT_MAX_SIZE or len(ramdisk) > RAMDISK_MAX_SIZE:
        raise ValueError(f"Generated boot image exceeds limits (boot={len(result)}, ramdisk={len(ramdisk)})")

    report = {
        "adbd_profile": adbd_profile,
        "already_shimmed_source": already_shimmed,
        "boot_bytes": len(result),
        "boot_sha256": sha(result),
        "ramdisk_bytes": len(ramdisk),
        "original_zimage_sha256": sha(kernel),
        "source_components": {name: sha(system_files[name]) for name in REQUIRED_SYSTEM_FILES},
        "adbd_root_sha256": sha(patched_adbd),
        "policy_root_sha256": sha(patched_sepolicy),
        "host_public_key_sha256": sha(pub_key),
        "enable_wlan": enable_wlan,
        "root_adb_transport": ("USB and WLAN tcp/5555" if enable_wlan else "USB only") + "; authorized host key required",
        "global_selinux_enforcing": True,
        "system_volume_writes": 0,
    }
    return result, report


def select_target_slot(
    active: str,
    slots_info: Dict[str, Dict[str, Any]],
    requested: str = "auto",
) -> Tuple[str, bool, str]:
    """Choose target slot and whether active slot should switch.

    Returns (target_slot, switch_slot, reason).
    """
    if active not in ("a", "b"):
        raise ValueError(f"Invalid active slot: {active!r}")
    inactive = "b" if active == "a" else "a"

    if requested in ("a", "b"):
        target = requested
        if not slots_info[target]["supported"]:
            raise ValueError(f"Requested slot {target.upper()} does not contain a supported FireOS system: {slots_info[target].get('error')}")
        return target, (target != active), f"explicit slot {target.upper()}"
    if requested == "active":
        if not slots_info[active]["supported"]:
            raise ValueError(f"Active slot {active.upper()} does not contain a supported FireOS system: {slots_info[active].get('error')}")
        return active, False, f"explicit active slot {active.upper()}"
    if requested == "inactive":
        if not slots_info[inactive]["supported"]:
            raise ValueError(f"Inactive slot {inactive.upper()} does not contain a supported FireOS system: {slots_info[inactive].get('error')}")
        return inactive, True, f"explicit inactive slot {inactive.upper()}"

    if requested != "auto":
        raise ValueError(f"Unknown --slot value: {requested!r}")

    act_ok = bool(slots_info[active]["supported"])
    inact_ok = bool(slots_info[inactive]["supported"])
    act_fp = slots_info[active].get("fingerprint")
    inact_fp = slots_info[inactive].get("fingerprint")

    if act_ok and inact_ok and (
        (act_fp and inact_fp and act_fp == inact_fp)
        or slots_info[active].get("hashes") == slots_info[inactive].get("hashes")
    ):
        return inactive, True, (
            f"Both slots have matching Stock FireOS; patching inactive slot {inactive.upper()} "
            f"and activating it keeps slot {active.upper()} as an untouched stock backup."
        )
    if act_ok:
        return active, False, (
            f"Active slot {active.upper()} has supported Stock FireOS while inactive slot {inactive.upper()} differs; "
            f"patching boot_{active} in place with rollback protection leaves slot {inactive.upper()} untouched."
        )
    if inact_ok:
        return inactive, True, (
            f"Inactive slot {inactive.upper()} has supported Stock FireOS while active slot {active.upper()} does not; "
            f"patching boot_{inactive} and activating slot {inactive.upper()} keeps slot {active.upper()} untouched."
        )
    raise ValueError(
        f"Neither slot contains a supported Stock FireOS system. "
        f"Slot A: {slots_info['a'].get('error') or slots_info['a'].get('fingerprint')}; "
        f"Slot B: {slots_info['b'].get('error') or slots_info['b'].get('fingerprint')}"
    )


class _RecoverySession:
    def __init__(self, adb_path: str, serial: str) -> None:
        self.adb = [adb_path, "-s", serial]
        self.board = None

    def shell(self, cmd: str) -> str:
        return capture(self.adb, "shell", "-T", cmd).decode("utf-8", "replace").strip()

    def exec_out(self, cmd: str) -> bytes:
        return capture(self.adb, "exec-out", cmd)

    def require_recovery(self) -> None:
        device = self.shell("getprop ro.product.device")
        rec_ver = self.shell("getprop ro.echo.recovery")
        if (
            capture(self.adb, "get-state").strip() != b"recovery"
            or device not in ("crumpet", "doebrite")
            or not rec_ver
            or self.shell("id -u") != "0"
        ):
            raise ValueError("Rooted Echo MT8167 RAM recovery is required")
        self.board = device

    def identity(self) -> Tuple[list[dict], str]:
        inv = partitions(self.exec_out("cat /proc/mtd").decode("utf-8", "replace"))
        item = next(p for p in inv if p["name"] == "idme_nand")
        idme = self.exec_out(f"cat /dev/mtd/mtd{item['index']}")
        return inv, sha(idme)

    def read_system_slot(self, slot: str, manifest: Dict[str, Any], fetch_bytes: bool = False) -> Dict[str, Any]:
        mnt = f"/tmp/crumpet-rootadb-sys-{slot}"
        info: Dict[str, Any] = {"slot": slot, "supported": False, "fingerprint": None, "hashes": {}}
        try:
            ubi_dev = self.shell(f"readlink -f /dev/crumpet/ubi/system_{slot}")
            m = re.fullmatch(r"/dev/ubi(\d+_\d+)", ubi_dev)
            if not m:
                info["error"] = f"missing /dev/crumpet/ubi/system_{slot}"
                return info
            ubiblock = self.shell(
                f"for p in /dev/block/ubiblock{m.group(1)} /dev/ubiblock{m.group(1)}; do "
                f"[ -b \"$p\" ] && echo \"$p\" && break; done"
            )
            if not ubiblock:
                info["error"] = f"missing ubiblock device for system_{slot} (/dev/block/ubiblock{m.group(1)})"
                return info
            self.shell(f"mkdir -p {mnt} && mount -t squashfs -o ro {shlex.quote(ubiblock)} {mnt}")
            try:
                fp = self.shell(
                    f"grep -m1 '^ro\\.build\\.fingerprint=' {mnt}/system/build.prop {mnt}/build.prop 2>/dev/null | head -n1 || true"
                )
                if "=" in fp:
                    info["fingerprint"] = fp.split("=", 1)[1].strip()
                files: Dict[str, bytes] = {}
                for rel in REQUIRED_SYSTEM_FILES:
                    full = f"{mnt}/{rel}"
                    exists = self.shell(f"[ -f {shlex.quote(full)} ] && echo ok || echo missing")
                    if exists != "ok":
                        info["error"] = f"missing {rel} in system_{slot}"
                        return info
                    if fetch_bytes or rel == "sbin/adbd":
                        data = self.exec_out(f"cat {shlex.quote(full)}")
                        files[rel] = data
                        info["hashes"][rel] = sha(data)
                    else:
                        info["hashes"][rel] = self.shell(f"sha256sum {shlex.quote(full)}").split()[0]
                try:
                    _, adbd_profile = patch_adbd(files["sbin/adbd"], manifest)
                except ValueError as err:
                    info["error"] = str(err)
                    return info
                info["adbd_profile"] = adbd_profile
                info["supported"] = True
                if fetch_bytes:
                    info["files"] = files
                return info
            finally:
                try:
                    self.shell(f"umount {mnt}; rmdir {mnt}")
                except subprocess.SubprocessError:
                    pass
        except subprocess.SubprocessError as err:
            info["error"] = f"could not mount system_{slot}: {err}"
            return info


def _check_doebrite_boot_header(sess: _RecoverySession, inventory: list[dict], slot: str) -> None:
    """Reject a Doebrite boot slot that already contains a Chain-B wrapped container."""
    import doebrite_bootchain
    boot_entry = next((p for p in inventory if p["name"] == f"boot_{slot}"), None)
    if boot_entry is None:
        return
    hdr = sess.exec_out(f"dd if=/dev/mtd/mtd{boot_entry['index']} bs=64 count=1 2>/dev/null")
    if len(hdr) >= 40 and hdr[:8] == b"ANDROID!":
        page_size = struct.unpack_from("<I", hdr, 36)[0]
        if page_size == doebrite_bootchain.PAGE_SIZE:
            raise ValueError(
                f"boot_{slot} already contains a Doebrite Chain-B container (not a stock Android boot image). "
                f"Restore stock boot_{slot} or select the untouched stock slot with --slot."
            )


def inspect_device(adb_path: str, serial: str, slot_choice: str = "auto", assets_dir: Path = ASSETS_DIR) -> Dict[str, Any]:
    manifest, _, _ = load_assets(assets_dir)
    sess = _RecoverySession(adb_path, serial)
    sess.require_recovery()
    inventory, _ = sess.identity()
    if sess.board == "doebrite":
        import doebrite_bootchain
        boot0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
        boot0_bytes = sess.exec_out(f"cat /dev/mtd/mtd{boot0_entry['index']}")
        if doebrite_bootchain.is_shared_gpt(boot0_bytes):
            raise ValueError(
                "Doebrite has a legacy shared-slot GPT (boot_b aliases boot_a in the running kernel). "
                "Run Mode 2 (--bootchain-only), power-cycle into RAM recovery so the kernel reloads "
                "independent 64 MiB slot offsets, then rerun Mode 3."
            )
    active = sess.shell("/sbin/crumpet-active-slot.sh")
    if active not in ("a", "b"):
        raise ValueError(f"Invalid active slot: {active!r}")
    slots = {s: sess.read_system_slot(s, manifest, fetch_bytes=False) for s in ("a", "b")}
    target, switch_slot, reason = select_target_slot(active, slots, slot_choice)
    if sess.board == "doebrite":
        _check_doebrite_boot_header(sess, inventory, target)
    return {
        "active_slot": active,
        "target_slot": target,
        "switch_slot": switch_slot,
        "reason": reason,
        "board": sess.board,
        "fingerprint": slots[target].get("fingerprint"),
        "adbd_profile": slots[target].get("adbd_profile"),
        "slots": slots,
    }


def _upload_verified(sess: _RecoverySession, local: Path, remote: str, expected_sha: str) -> None:
    if digest_file(local) != expected_sha:
        raise ValueError(f"Local file changed before upload: {local}")
    subprocess.run(sess.adb + ["push", str(local), remote], check=True, timeout=300)
    got = sess.shell("sha256sum " + shlex.quote(remote)).split()[0]
    if got != expected_sha:
        raise ValueError(f"ADB upload readback mismatch for {remote}")


def _write_block_scratch(scratch: Path, block: bytes) -> None:
    with scratch.open("r+b") as stream:
        stream.write(block)
        stream.flush()
        os.fsync(stream.fileno())


def _write_mtd_blocks(
    sess: _RecoverySession,
    helper_remote: str,
    mtd_dev: str,
    old_data: Optional[bytes],
    new_data: bytes,
    block_scratch: Path,
    remote_dir: str,
    bind_fn,
    event_fn,
    limited: bool = False,
) -> list[int]:
    """Write every differing (or unreadable during rollback) 256 KiB block and verify readback."""
    if len(new_data) % BLOCK != 0:
        raise ValueError("MTD image size must be an exact multiple of 256 KiB")
    if old_data is not None and len(old_data) != len(new_data):
        raise ValueError("MTD old/new sizes differ")
    remote_blk = f"{remote_dir}/block.bin"
    written_offsets: list[int] = []
    for offset in range(0, len(new_data), BLOCK):
        new_blk = new_data[offset:offset + BLOCK]
        blk_sha = sha(new_blk)
        if old_data is not None:
            if old_data[offset:offset + BLOCK] == new_blk:
                continue
        else:
            # Rollback mode: compare current NAND block; treat unreadable blocks as needing restore.
            try:
                sess.shell(f"{helper_remote} read {mtd_dev} {offset} {BLOCK} {remote_blk}.rb")
                if sess.shell("sha256sum " + shlex.quote(remote_blk + ".rb")).split()[0] == blk_sha:
                    continue
            except subprocess.SubprocessError:
                pass
        bind_fn()
        _write_block_scratch(block_scratch, new_blk)
        _upload_verified(sess, block_scratch, remote_blk, blk_sha)
        written_offsets.append(offset)
        sess.shell(f"{helper_remote} write {mtd_dev} {offset} {remote_blk}")
        sess.shell(f"{helper_remote} read {mtd_dev} {offset} {BLOCK} {remote_blk}.rb")
        rb_sha = sess.shell("sha256sum " + shlex.quote(remote_blk + ".rb")).split()[0]
        if rb_sha != blk_sha:
            raise RuntimeError(f"Readback mismatch on {mtd_dev} at offset 0x{offset:x}")
    full_sha = sha(new_data)
    if limited:
        full_remote = f"{remote_dir}/full-readback.bin"
        sess.shell(f"{helper_remote} read {mtd_dev} 0 {len(new_data)} {full_remote}")
        got_full = sess.shell("sha256sum " + shlex.quote(full_remote)).split()[0]
    else:
        got_full = sess.shell("sha256sum " + shlex.quote(mtd_dev)).split()[0]
    if got_full != full_sha:
        raise RuntimeError(f"Full partition readback mismatch on {mtd_dev}: {got_full} != {full_sha}")
    event_fn("boot-verified", device=mtd_dev, blocks_written=len(written_offsets), sha256=full_sha)
    return written_offsets


def _best_effort_event(log_path: Path, kind: str, **values: Any) -> None:
    line = json.dumps(dict(event=kind, **values))
    try:
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError as err:
        print(f"Could not persist event log: {err}", flush=True)
    print(line, flush=True)


def install_live(args: argparse.Namespace) -> None:
    manifest, _, _ = load_assets(ASSETS_DIR)
    pub_key = validate_adb_public_key(args.adb_public_key.read_bytes())
    enable_wlan = not bool(args.usb_only)

    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    log_path = work / "events.jsonl"
    token = uuid.uuid4().hex
    remote_dir = f"/tmp/crumpet-rootadb.{token}"

    def event(kind: str, **values: Any) -> None:
        _best_effort_event(log_path, kind, **values)

    sess = _RecoverySession(args.adb, args.serial)
    sess.require_recovery()
    inventory, idme_sha = sess.identity()

    def bind() -> None:
        sess.require_recovery()
        cur_inv, cur_idme = sess.identity()
        if cur_inv != inventory or cur_idme != idme_sha:
            raise ValueError("Physical device or MTD layout changed; refusing write/rollback")

    active = sess.shell("/sbin/crumpet-active-slot.sh")
    if active not in ("a", "b"):
        raise ValueError(f"Invalid active slot: {active!r}")
    if args.expect_active_slot and active != args.expect_active_slot:
        raise ValueError(f"Active slot changed ({active} != {args.expect_active_slot})")

    # Acquire the shared device-wide installation lock BEFORE taking snapshots.
    sess.shell(
        f"if mkdir -m 0700 {LOCK} 2>/dev/null; then echo {token} > {LOCK}/owner; "
        f"else [ \"$(cat {LOCK}/owner)\" = {token} ]; fi"
    )
    sess.shell(f"mkdir -p {remote_dir} && chmod 0700 {remote_dir}")

    try:
        slots = {s: sess.read_system_slot(s, manifest, fetch_bytes=False) for s in ("a", "b")}
        target, switch_slot, reason = select_target_slot(active, slots, args.slot)
        expect_target = getattr(args, "expect_target_slot", None)
        if expect_target and target != expect_target:
            raise ValueError(f"Target slot changed since preview ({target} != {expect_target})")
        event("slot-selected", active=active, target=target, switch_slot=switch_slot, reason=reason)

        board = sess.board
        if board == "doebrite":
            import doebrite_bootchain
            boot0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
            boot0_check = sess.exec_out(f"cat /dev/mtd/mtd{boot0_entry['index']}")
            if doebrite_bootchain.is_shared_gpt(boot0_check):
                raise ValueError(
                    "Doebrite has a legacy shared-slot GPT (boot_b aliases boot_a in the running kernel). "
                    "Run Mode 2 (--bootchain-only), power-cycle into RAM recovery so the kernel reloads "
                    "independent 64 MiB slot offsets, then rerun Mode 3."
                )
            _check_doebrite_boot_header(sess, inventory, target)

        # Fetch all 5 required system files directly from the Dot's read-only system_<target>
        sys_info = sess.read_system_slot(target, manifest, fetch_bytes=True)
        if not sys_info["supported"]:
            raise ValueError(f"Target slot {target} became unsupported: {sys_info.get('error')}")
        system_files = sys_info["files"]
        sys_dir = work / f"system_{target}-originals"
        sys_dir.mkdir()
        for rel, data in system_files.items():
            dest = sys_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)

        # Snapshot boot_<target> (verified double-read)
        boot_entry = next(p for p in inventory if p["name"] == f"boot_{target}")
        if boot_entry["erase_size"] != BLOCK or boot_entry["size"] != BOOT_MAX_SIZE:
            raise ValueError(f"Unexpected boot_{target} geometry: {boot_entry}")
        boot_dev = f"/dev/mtd/mtd{boot_entry['index']}"
        orig_boot_path = work / f"original-boot_{target}.bin"
        orig_boot_sha = copy_partition(sess.adb, boot_dev, boot_entry["size"], orig_boot_path)
        orig_boot_bytes = orig_boot_path.read_bytes()
        event("boot-snapshot-verified", partition=f"boot_{target}", sha256=orig_boot_sha)

        # Build & verify the patched Root-ADB boot image BEFORE any NAND writes!
        new_boot_img, build_manifest = build_root_adb_boot_image(
            orig_boot_bytes, system_files, pub_key, enable_wlan=enable_wlan, assets_dir=ASSETS_DIR
        )
        new_boot_path = work / "root-adb-boot.img"
        new_boot_path.write_bytes(new_boot_img)
        if board == "doebrite":
            import doebrite_bootchain
            lk_entry = next(p for p in inventory if p["name"] == "lk_a")
            lk_bytes = sess.exec_out(f"cat /dev/mtd/mtd{lk_entry['index']}")
            new_boot_img, wrap_manifest = doebrite_bootchain.wrap_boot_image(
                new_boot_img, lk_bytes, target
            )
            build_manifest["doebrite_chainb"] = wrap_manifest
            event("container-built", target=target, sha256=wrap_manifest["image_sha256"],
                  payload_end=wrap_manifest["payload_end"])
        padded_new_boot = new_boot_img.ljust(BOOT_MAX_SIZE, b"\xff")

        # Pre-allocate the 256 KiB scratch file while disk space is available so rollback cannot ENOSPC.
        block_scratch = work / "block-scratch.bin"
        block_scratch.write_bytes(bytes(BLOCK))

        plan_report = {
            "board": board,
            "active_slot": active,
            "target_slot": target,
            "switch_slot": switch_slot,
            "reason": reason,
            "fingerprint": sys_info.get("fingerprint"),
            "idme_sha256": idme_sha,
            "original_boot_sha256": orig_boot_sha,
            "padded_boot_sha256": sha(padded_new_boot),
            "build": build_manifest,
        }
        (work / "root-adb-plan.json").write_text(json.dumps(plan_report, indent=2) + "\n", encoding="utf-8")
        event("plan-ready", target=target, switch_slot=switch_slot, transport=build_manifest["root_adb_transport"])

        if not args.execute:
            return

        # Verify and upload rollback MTD helper
        tool_hashes = json.loads((ROLLBACK_DIR / "tools.json").read_text(encoding="utf-8"))
        mtd_helper_local = ROLLBACK_DIR / "crumpet-rollback-mtd"
        mtd_helper_sha = tool_hashes["crumpet-rollback-mtd"]
        if digest_file(mtd_helper_local) != mtd_helper_sha:
            raise ValueError("crumpet-rollback-mtd SHA-256 mismatch")
        mtd_helper_remote = f"{remote_dir}/crumpet-rollback-mtd"
        _upload_verified(sess, mtd_helper_local, mtd_helper_remote, mtd_helper_sha)
        sess.shell(f"chmod 0700 {mtd_helper_remote}")

        # Bad-block preflight on boot_<target> before ANY write
        sess.shell(f"{mtd_helper_remote} check {boot_dev} 0 {BOOT_MAX_SIZE}")

        # Snapshot original bootchain partitions before Step 1 so outer rollback can restore them too.
        gpt_dirty = False
        orig_gpt_bytes = None
        crumpet_bc_dirty = False
        orig_crumpet_boot0 = None
        orig_crumpet_tee1 = None
        boot_dirty = False
        slot_dirty = False
        powered_off = False
        try:
            # Step 1: Ensure bootchain patch is installed (inside the unified rollback scope)
            if not args.skip_bootchain:
                if board == "doebrite":
                    import doebrite_bootchain
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    mtd0_dev = f"/dev/mtd/mtd{mtd0_entry['index']}"
                    orig_gpt_path = work / "original-brhgptpl_0.bin"
                    orig_gpt_path.write_bytes(sess.exec_out(f"cat {mtd0_dev}"))
                    orig_gpt_bytes = orig_gpt_path.read_bytes()
                    gpt_dirty = True
                    doebrite_bootchain.install(SimpleNamespace(
                        adb=args.adb,
                        serial=args.serial,
                        work=work / "bootchain",
                        ensure=True,
                        execute=True,
                        yes=True,
                        helper=mtd_helper_remote,
                    ))
                    try:
                        plan = json.loads((work / "bootchain/install-plan.json").read_text())
                        gpt_dirty = plan.get("bootchain_state") == "installed"
                    except (OSError, ValueError):
                        gpt_dirty = True
                else:
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    tee1_entry = next(p for p in inventory if p["name"] == "tee1")
                    orig_crumpet_boot0 = sess.exec_out(f"cat /dev/mtd/mtd{mtd0_entry['index']}")
                    orig_crumpet_tee1 = sess.exec_out(f"cat /dev/mtd/mtd{tee1_entry['index']}")
                    (work / "original-brhgptpl_0.bin").write_bytes(orig_crumpet_boot0)
                    (work / "original-tee1.bin").write_bytes(orig_crumpet_tee1)
                    crumpet_bc_dirty = True
                    install_bootchain.install(SimpleNamespace(
                        adb=args.adb,
                        serial=args.serial,
                        work=work / "bootchain",
                        dummy_meid=True,
                        ensure=True,
                        execute=True,
                        yes=True,
                        button_fastboot=True,
                        donor_dir=args.donor_dir,
                        donor_ota=args.donor_ota,
                        download_donor=bool(args.download_donor),
                    ))
                    try:
                        plan = json.loads((work / "bootchain/install-plan.json").read_text())
                        crumpet_bc_dirty = plan.get("bootchain_state") != "already-installed"
                    except (OSError, ValueError):
                        crumpet_bc_dirty = True

            # Step 2: Write patched boot_<target> and optionally switch slot, with automatic rollback
            boot_dirty = True
            _write_mtd_blocks(
                sess, mtd_helper_remote, boot_dev,
                orig_boot_bytes, padded_new_boot,
                block_scratch, remote_dir, bind, event,
                limited=(board == "doebrite"),
            )
            if switch_slot:
                slot_dirty = True
                misc_entry = next(p for p in inventory if p["name"] == "misc")
                misc_dev = f"/dev/mtd/mtd{misc_entry['index']}"
                bind()
                if board == "doebrite":
                    import doebrite_bootchain
                    doebrite_bootchain.activate_slot_stable(sess.shell, mtd_helper_remote, misc_dev, target)
                else:
                    sess.shell(f"{mtd_helper_remote} bcb-activate {misc_dev} {target}")
                    if sess.shell("/sbin/crumpet-active-slot.sh") != target:
                        raise RuntimeError(f"Failed to activate slot {target}")
                event("slot-activated", active_slot=target)
            if not args.no_poweroff:
                finish_install.finish(sess.adb)
                powered_off = True
        except BaseException as err:
            if powered_off:
                raise
            event("write-failed", error=str(err))
            rb_errors = []
            if slot_dirty:
                try:
                    bind()
                    misc_entry = next(p for p in inventory if p["name"] == "misc")
                    misc_dev = f"/dev/mtd/mtd{misc_entry['index']}"
                    if sess.shell("/sbin/crumpet-active-slot.sh") != active:
                        sess.shell(f"{mtd_helper_remote} bcb-select {misc_dev} {active}")
                    if sess.shell("/sbin/crumpet-active-slot.sh") != active:
                        raise RuntimeError("Could not restore original active slot")
                    event("rollback-slot-verified", active_slot=active)
                except BaseException as rb_err:
                    rb_errors.append(f"slot: {rb_err}")
            if boot_dirty:
                try:
                    _write_mtd_blocks(
                        sess, mtd_helper_remote, boot_dev,
                        None, orig_boot_bytes,
                        block_scratch, remote_dir, bind, event,
                        limited=(board == "doebrite"),
                    )
                    event("rollback-boot-verified", partition=f"boot_{target}", sha256=orig_boot_sha)
                except BaseException as rb_err:
                    rb_errors.append(f"boot_{target}: {rb_err}")
            if gpt_dirty and orig_gpt_bytes is not None:
                try:
                    bind()
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    mtd0_dev = f"/dev/mtd/mtd{mtd0_entry['index']}"
                    gpt_src = work / "restore-brhgptpl_0.bin"
                    gpt_src.write_bytes(orig_gpt_bytes)
                    _upload_verified(sess, gpt_src, f"{remote_dir}/restore-gpt.bin", sha(orig_gpt_bytes))
                    sess.shell(f"{mtd_helper_remote} write {mtd0_dev} 0 {remote_dir}/restore-gpt.bin")
                    sess.shell(f"{mtd_helper_remote} read {mtd0_dev} 0 {len(orig_gpt_bytes)} {remote_dir}/restore-gpt-rb.bin")
                    if sess.shell("sha256sum " + shlex.quote(f"{remote_dir}/restore-gpt-rb.bin")).split()[0] != sha(orig_gpt_bytes):
                        raise RuntimeError("GPT rollback readback mismatch")
                    event("rollback-gpt-verified", sha256=sha(orig_gpt_bytes))
                except BaseException as rb_err:
                    rb_errors.append(f"brhgptpl_0: {rb_err}")
            if crumpet_bc_dirty and orig_crumpet_boot0 is not None and orig_crumpet_tee1 is not None:
                try:
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    tee1_entry = next(p for p in inventory if p["name"] == "tee1")
                    _write_mtd_blocks(
                        sess, mtd_helper_remote, f"/dev/mtd/mtd{mtd0_entry['index']}",
                        None, orig_crumpet_boot0, block_scratch, remote_dir, bind, event,
                    )
                    _write_mtd_blocks(
                        sess, mtd_helper_remote, f"/dev/mtd/mtd{tee1_entry['index']}",
                        None, orig_crumpet_tee1, block_scratch, remote_dir, bind, event,
                    )
                    event("rollback-bootchain-verified",
                          boot0_sha256=sha(orig_crumpet_boot0), tee1_sha256=sha(orig_crumpet_tee1))
                except BaseException as rb_err:
                    rb_errors.append(f"bootchain: {rb_err}")
            if rb_errors:
                raise RuntimeError(
                    f"Root-ADB installation failed ({err}) and ROLLBACK INCOMPLETE ({'; '.join(rb_errors)}). "
                    f"Keep RAM recovery powered!"
                ) from err
            raise RuntimeError(
                f"Root-ADB installation failed ({err}). Original boot_{target} and slot {active.upper()} were restored."
            ) from err

        event("root-adb-complete", target=target, switch_slot=switch_slot, transport=build_manifest["root_adb_transport"])
    finally:
        try:
            sess.shell(
                f"rm -rf {remote_dir}; "
                f"[ -f {LOCK}/owner ] && [ \"$(cat {LOCK}/owner)\" = {token} ] && rm -f {LOCK}/owner && rmdir {LOCK}"
            )
        except (OSError, subprocess.SubprocessError):
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--work", type=Path, help="new private backup/output directory")
    parser.add_argument("--adb-public-key", type=Path, help="path to host adbkey.pub to authorize")
    parser.add_argument("--slot", default="auto", choices=("auto", "active", "inactive", "a", "b"))
    parser.add_argument("--expect-active-slot", choices=("a", "b"))
    parser.add_argument("--expect-target-slot", choices=("a", "b"), help="abort if target selection differs from the confirmed preview")
    parser.add_argument("--usb-only", action="store_true", help="disable WLAN tcp/5555 (default: USB + WLAN tcp/5555)")
    parser.add_argument("--donor-dir", type=Path, help="directory containing verified NS6548 donor files")
    parser.add_argument("--donor-ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA file")
    parser.add_argument("--download-donor", action="store_true")
    parser.add_argument("--skip-bootchain", action="store_true", help="skip install_bootchain --ensure step")
    parser.add_argument("--no-poweroff", action="store_true", help="skip unmount/poweroff after writing")
    parser.add_argument("--check-assets", action="store_true", help="validate bundled Root-ADB assets (and optional --adb-public-key) offline")
    parser.add_argument("--inspect-json", action="store_true", help="inspect connected recovery slots and print JSON summary")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()

    if args.check_assets:
        manifest, _, _ = load_assets(ASSETS_DIR)
        if args.adb_public_key:
            validate_adb_public_key(args.adb_public_key.read_bytes())
        print(f"Root-ADB assets verified ({len(manifest['adbd_patches'])} adbd profile(s))")
        return

    if args.inspect_json:
        info = inspect_device(args.adb, args.serial, args.slot, ASSETS_DIR)
        print(json.dumps(info, indent=2))
        return

    if not args.work or not args.adb_public_key:
        parser.error("--work and --adb-public-key are required")
    if args.execute and not args.yes:
        parser.error("--execute requires --yes")
    install_live(args)


if __name__ == "__main__":
    main()
