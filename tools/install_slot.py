"""Install boot and system images through Echo MT8167 RAM recovery."""
import argparse
import base64
import binascii
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys


FILES = ("boot.img", "system.img")


def provisions(path, adb_public_key=None):
    config = json.loads(path.read_text(encoding="utf-8-sig")) if path is not None else {}
    if not isinstance(config, dict) or set(config) - {"write_data", "wifi", "adb"}:
        raise ValueError("Expected write_data, wifi and optional adb in the installer config")
    write_data = config.get("write_data", False)
    if not isinstance(write_data, bool):
        raise ValueError("write_data must be true or false")
    if not write_data:
        if adb_public_key is not None:
            raise ValueError("--adb-public-key requires --config with write_data enabled")
        return {}
    wifi = config.get("wifi")
    if not isinstance(wifi, dict) or set(wifi) != {"ssid", "password"}:
        raise ValueError("Expected wifi.ssid and wifi.password")
    ssid, password = wifi["ssid"], wifi["password"]
    if not isinstance(ssid, str) or not 1 <= len(ssid.encode("utf-8")) <= 32 or "\x00" in ssid:
        raise ValueError("Wi-Fi SSID must be 1–32 UTF-8 bytes and contain no NUL")
    if not isinstance(password, str) or not password.isascii():
        raise ValueError("Enter a WPA2-Personal passphrase or 64-digit hexadecimal PSK")
    if re.fullmatch("[a-fA-F0-9]{64}", password):
        psk = password.lower()
    elif 8 <= len(password) <= 63 and password.isprintable():
        psk = hashlib.pbkdf2_hmac("sha1", password.encode(), ssid.encode(), 4096, 32).hex()
    else:
        raise ValueError("Enter a WPA2-Personal passphrase of 8–63 printable ASCII characters or a hex PSK")
    files = {"wifi.conf": (
        "ctrl_interface=/data/misc/wifi/sockets\n"
        "disable_scan_offload=1\nupdate_config=1\npmf=1\nwowlan_triggers=any\n"
        f"network={{\n    ssid={ssid.encode().hex()}\n    psk={psk}\n    key_mgmt=WPA-PSK\n}}\n"
    ).encode("ascii")}
    adb = config.get("adb", {})
    if not isinstance(adb, dict) or set(adb) - {"public_key_file"}:
        raise ValueError("Expected optional adb.public_key_file")
    key_path = adb.get("public_key_file", "")
    if not isinstance(key_path, str):
        raise ValueError("adb.public_key_file must be a path or an empty string")
    if adb_public_key is not None and key_path:
        raise ValueError("Set either adb.public_key_file or --adb-public-key")
    if adb_public_key is None and key_path:
        adb_public_key = path.parent / Path(key_path).expanduser()
    if adb_public_key is not None:
        key_source = adb_public_key.read_bytes().splitlines()
        if len(key_source) != 1 or not key_source[0].split():
            raise ValueError("Expected a single Android adbkey.pub line")
        encoded = key_source[0].split()[0]
        try:
            key = base64.b64decode(encoded, validate=True)
        except binascii.Error:
            raise ValueError("Invalid Android ADB public key") from None
        if len(key) != 524 or key[:4] != b"\x40\x00\x00\x00" or struct.unpack_from("<I", key, 520)[0] not in (3, 65537):
            raise ValueError("Invalid Android ADB public key")
        files["adb.pub"] = encoded + b"\n"
    return files


def install(args, files, record=None, activate=True, bind=None):
    adb = [args.adb, "-s", args.serial]

    def shell(command, contents=None):
        result = subprocess.run(adb + ["shell", "-T", command], input=contents,
                                capture_output=True, timeout=300, check=True)
        return result.stdout.decode().strip()

    def put(path, data):
        quoted = shlex.quote(path)
        digest = hashlib.sha256(data).hexdigest()
        shell(f"set -e; umask 077; cat > {quoted}; "
              f"set -- $(sha256sum {quoted}); [ \"$1\" = {digest} ]", data)

    if shell("getprop ro.product.device") not in ("crumpet", "doebrite") or not shell("getprop ro.echo.recovery"):
        raise ValueError("Start Echo MT8167 RAM recovery before installing")
    if bind is not None:
        bind()
    owner = getattr(args, "transaction_token", None)
    if owner is not None and not re.fullmatch(r"[0-9a-f]{32}", owner):
        raise ValueError("Invalid transaction lock owner")
    shell("mkdir -m 0700 /tmp/crumpet-slot-install.lock")
    try:
        if owner:
            put("/tmp/crumpet-slot-install.lock/owner", (owner + "\n").encode("ascii"))
        write_slot(args, adb, shell, put, files, record, activate, bind=bind)
    finally:
        if owner:
            shell("rm -f /tmp/crumpet-slot-install.lock/owner")
        shell("rmdir /tmp/crumpet-slot-install.lock")


@contextmanager
def staging_directory(shell, image_size, name, userdata_ready, record=None):
    userdata_free = 0
    if userdata_ready:
        report = shell("df -Pk /data")
        rows = re.findall(r"^\S+[ \t]+\d+[ \t]+\d+[ \t]+(\d+)[ \t]+\d+%[ \t]+/\S*[ \t\r]*$",
                          report, re.MULTILINE)
        if rows:
            userdata_free = int(rows[-1]) * 1024
    use_userdata = userdata_free >= image_size + 8 * 1024 * 1024
    if use_userdata:
        prefix = "/data/.crumpet-slot"
        print(f"Staging {name} in Userdata ({userdata_free} bytes free, 8 MiB reserve)", flush=True)
    else:
        memory = {name: int(kib) * 1024 for name, kib in
                  re.findall(r"^(\w+):[ \t]*(\d+) kB[ \t\r]*$", shell("cat /proc/meminfo"), re.MULTILINE)}
        available = memory.get("MemAvailable", memory.get("MemFree", 0))
        required = image_size + 32 * 1024 * 1024
        if available < required:
            raise ValueError(f"Insufficient staging space: Userdata has {userdata_free} bytes free "
                             f"(image plus 8 MiB required); recovery RAM has {available} bytes "
                             f"available ({required} required)")
        prefix = "/tmp/crumpet-slot"
        print(f"Userdata staging has insufficient space or is unavailable ({userdata_free} bytes free); "
              f"staging {name} in recovery RAM", flush=True)
    scratch = shell(f"umask 077; mktemp -d {prefix}.XXXXXXXX")
    if not re.fullmatch(re.escape(prefix) + r"\.[A-Za-z0-9]{8}", scratch):
        raise ValueError("Unexpected recovery staging directory")
    mounted = False
    try:
        if record is not None:
            record(scratch)
        if not use_userdata:
            shell(f"mount -t tmpfs -o size={image_size + 4 * 1024 * 1024},mode=0700 tmpfs {scratch}")
            mounted = True
        yield scratch
    finally:
        if mounted:
            shell(f"set -e; rm -f {scratch}/boot.img {scratch}/system.img; umount {scratch}")
        elif use_userdata:
            shell(f"set -e; rm -f {scratch}/boot.img {scratch}/system.img")
        shell(f"set -e; rmdir {scratch}; sync")


def mount_userdata(shell):
    shell("if ! grep -q ' /data ' /proc/mounts; then /sbin/crumpet-mount.sh mount /data; fi; "
              "set -e; device=$(readlink -f /dev/crumpet/ubi/userdata); [ -c \"$device\" ]; "
              "while read -r src target fs opts rest; do "
              "[ \"$target\" = /data ] || continue; "
              "[ \"$fs\" = ubifs ] && [ \"$(readlink -f \"$src\")\" = \"$device\" ] || exit 1; "
              "case ,$opts, in *,rw,*) exit 0;; *) exit 1;; esac; done </proc/mounts; exit 1")


def _target_system_mounts(mounts_table, ubi_device, slot):
    sources = {f"/dev/crumpet/ubi/system_{slot}"}
    if ubi_device:
        sources.add(ubi_device)
        m = re.fullmatch(r"/dev/ubi(\d+_\d+)", ubi_device)
        if m:
            sources.add(f"/dev/block/ubiblock{m.group(1)}")
            sources.add(f"/dev/ubiblock{m.group(1)}")
    targets = []
    for line in mounts_table.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        src = fields[0]
        target = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[1])
        if src in sources or target == f"/system_{slot}":
            if target not in targets:
                targets.append(target)
    return list(reversed(targets))


def unmount_target_system(shell, slot):
    ubi_device = shell(f"readlink -f /dev/crumpet/ubi/system_{slot} 2>/dev/null || true")
    mounts_table = shell("cat /proc/mounts")
    targets = _target_system_mounts(mounts_table, ubi_device, slot)
    if not targets:
        return
    for target in targets:
        shell("umount " + shlex.quote(target))
    remaining = _target_system_mounts(shell("cat /proc/mounts"), ubi_device, slot)
    if remaining:
        raise ValueError(f"Target system_{slot} remains mounted before flashing: {', '.join(remaining)}")


def _wrap_doebrite_boot(adb, shell, images, slot):
    """Wrap a standard Android boot.img into a Doebrite Chain-B container."""
    import tempfile
    from backup_device import partitions
    import doebrite_bootchain

    boot_img = (images / "boot.img").read_bytes()
    inventory = partitions(shell("cat /proc/mtd"))
    boot0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
    boot0_bytes = subprocess.run(
        adb + ["exec-out", f"cat /dev/mtd/mtd{boot0_entry['index']}"],
        check=True, capture_output=True, timeout=180,
    ).stdout
    if doebrite_bootchain.is_shared_gpt(boot0_bytes):
        raise ValueError(
            "Doebrite has a legacy shared-slot GPT (boot_b aliases boot_a in the running kernel). "
            "Run Mode 2 (--bootchain-only), power-cycle into RAM recovery so the kernel reloads "
            "independent 64 MiB slot offsets, then rerun Mode 1."
        )
    if not doebrite_bootchain.is_gpt_64m(boot0_bytes):
        raise ValueError(
            "Doebrite requires the 64 MiB Chain-B GPT before flashing boot images. "
            "Use install_transaction.py (or run doebrite_bootchain.py first)."
        )
    lk_entry = next(p for p in inventory if p["name"] == "lk_a")
    lk_dev = f"/dev/mtd/mtd{lk_entry['index']}"
    lk_bytes = subprocess.run(adb + ["exec-out", "cat " + lk_dev], check=True,
                              capture_output=True, timeout=180).stdout
    wrapped, manifest = doebrite_bootchain.wrap_boot_image(boot_img, lk_bytes, slot)
    handle = tempfile.NamedTemporaryFile(prefix="doebrite-boot-", suffix=".bin", delete=False)
    try:
        handle.write(wrapped)
        handle.close()
    except BaseException:
        handle.close()
        Path(handle.name).unlink(missing_ok=True)
        raise
    misc_entry = next(p for p in inventory if p["name"] == "misc")
    print(f"Doebrite Chain-B boot_{slot} container: {manifest['image_sha256']} "
          f"(payload end {manifest['payload_end']})", flush=True)
    return Path(handle.name), f"/dev/mtd/mtd{misc_entry['index']}"


def write_slot(args, adb, shell, put, files, record=None, activate=True, bind=None):
    active = shell("/sbin/crumpet-active-slot.sh")
    if active not in ("a", "b"):
        raise ValueError("Could not determine the active slot")
    if args.expect_active_slot is not None and active != args.expect_active_slot:
        raise ValueError(f"Active slot changed from {args.expect_active_slot.upper()} to {active.upper()}")
    slot = "b" if active == "a" else "a"
    userdata_ready = False
    try:
        mount_userdata(shell)
        userdata_ready = True
    except subprocess.CalledProcessError:
        if files:
            raise ValueError("Could not mount writable Userdata for the requested settings") from None
    board = "doebrite" if shell("getprop ro.product.device") == "doebrite" else "crumpet"
    boot_source = None
    misc_device = "/dev/mtd/mtd9"
    if board == "doebrite":
        boot_source, misc_device = _wrap_doebrite_boot(adb, shell, args.images, slot)
    print(f"Writing inactive slot {slot.upper()}", flush=True)
    try:
        for partition in ("system", "boot"):
            name = partition + ".img"
            source = boot_source if partition == "boot" and boot_source is not None else args.images / name
            with staging_directory(shell, source.stat().st_size, name, userdata_ready, record) as scratch:
                if bind is not None:
                    bind()
                subprocess.run(adb + ["push", str(source), f"{scratch}/{name}"],
                               check=True, timeout=300)
                if partition == "system":
                    unmount_target_system(shell, slot)
                if bind is not None:
                    bind()
                try:
                    print(shell(f"/sbin/crumpet-flash.sh {partition}_{slot} {scratch}/{partition}.img --raw"), flush=True)
                except subprocess.CalledProcessError as error:
                    detail = ((error.stderr or b"") + b"\n" + (error.stdout or b"")).decode(errors="replace").strip()
                    raise ValueError(f"Writing {partition}_{slot} failed (exit {error.returncode}). {detail}") from None
        if files:
            if bind is not None:
                bind()
            profile = f"/data/echomuse-clean-v1-{slot}"
            generation = shell(f"set -e; umask 077; [ ! -L {profile} ]; "
                               f"mkdir -p {profile}; mktemp -d {profile}/install.XXXXXXXX")
            if not re.fullmatch(re.escape(profile) + r"/install\.[A-Za-z0-9]{8}", generation):
                raise ValueError("Unexpected EchoMuse data directory")
            for name, contents in files.items():
                put(f"{generation}/{name}", contents)
            # Publish the generation only after the images and both inputs are verified.
            put(f"{generation}/selected", (generation.rsplit("/", 1)[1] + "\n").encode())
            shell(f"set -e; [ ! -d {profile}/selected ]; sync; "
                  f"mv -f {generation}/selected {profile}/selected; sync")
        if activate:
            if bind is not None:
                bind()
            if board == "doebrite":
                import doebrite_bootchain
                # Use the built-in recovery helper; transaction/patch paths use their pinned copy.
                print(doebrite_bootchain.activate_slot_stable(shell, "/sbin/crumpet-rollback-mtd",
                                                              misc_device, slot), flush=True)
            else:
                print(shell(f"set -e; [ \"$(/sbin/crumpet-active-slot.sh)\" = {active} ]; "
                            f"/sbin/crumpet-bcb.sh activate {slot}"), flush=True)
    finally:
        if boot_source is not None:
            boot_source.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, required=True, help="directory containing boot.img and system.img")
    parser.add_argument("--config", type=Path, help="local EchoMuse Wi-Fi and optional ADB configuration")
    parser.add_argument("--adb-public-key", type=Path, help="public ADB key for this run when the JSON key field is empty")
    parser.add_argument("--adb", default="adb", help="ADB executable")
    parser.add_argument("--serial", default="0123456789ABCDEF", help="recovery ADB transport serial")
    parser.add_argument("--expect-active-slot", choices=("a", "b"), help="abort if the active slot differs from the preview")
    parser.add_argument("--check", action="store_true", help="check file presence and config offline")
    args = parser.parse_args()
    try:
        for name in FILES:
            if not (args.images / name).is_file():
                raise ValueError(f"Missing image file: {args.images / name}")
        files = provisions(args.config, args.adb_public_key)
        print("EchoMuse data setup enabled" if files else "Image installation only", flush=True)
        if not args.check:
            install(args, files)
    except json.JSONDecodeError:
        parser.exit(1, "Invalid JSON in installer configuration\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        parser.exit(1, "ADB or recovery did not complete an installation step. Check the recovery connection and slot status.\n")


if __name__ == "__main__":
    main()
