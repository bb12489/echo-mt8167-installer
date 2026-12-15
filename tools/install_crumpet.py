#!/usr/bin/env python3
"""Cross-platform interactive & CLI installer wizard for Echo MT8167 RAM Recovery (Linux/macOS/Windows)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BUNDLE = Path(__file__).resolve().parents[1]
REQUIRED_BUNDLE_FILES = (
    "tools/install_slot.py",
    "tools/install_transaction.py",
    "tools/install_bootchain.py",
    "tools/donor_ota.py",
    "tools/sepolicy_patch.py",
    "tools/patch_fireos_root_adb.py",
    "tools/backup_device.py",
    "tools/finish_install.py",
    "tools/run_crumpet_fastboot.py",
    "tools/build_crumpet_fastboot.py",
    "tools/device_data.py",
    "tools/doebrite_bootchain.py",
    "tools/doebrite_stage2.S",
    "assets/rollback/tools.json",
    "assets/rollback/crumpet-rollback-mtd",
    "assets/rollback/crumpet-rollback-ubi",
    "assets/bootchain/profile.json",
    "assets/root-adb/manifest.json",
    "assets/root-adb/slot-entry.bin",
    "assets/root-adb/busybox",
    "recovery-tools.json",
    "echomuse-install.json",
)
RECOVERY_BUNDLE_CANDIDATES = ("crumpet-recovery.bin",)
RECOVERY_BUNDLE_BY_BOARD = {
    "crumpet": RECOVERY_BUNDLE_CANDIDATES,
    "doebrite": ("doebrite-recovery.bin",),
}
SUPPORTED_BOARDS = ("crumpet", "doebrite")
INITRAMFS_ASSET = "assets/recovery/crumpet-initramfs.cpio.gz"

FASTBOOT_VID = 0x0BB4
FASTBOOT_PID = 0x0C01


class WizardError(RuntimeError):
    def __init__(self, step: str, message: str) -> None:
        super().__init__(message)
        self.step = step


def run_checked(cmd: List[str], description: str) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = "\n".join(s for s in (proc.stdout.strip(), proc.stderr.strip()) if s).strip()
        raise RuntimeError(f"{description} (exit code {proc.returncode}). {detail}")
    return proc.stdout.strip()


def find_adb(explicit: Optional[str], bundle: Path = BUNDLE) -> str:
    candidates: List[str] = []
    if explicit:
        candidates.append(explicit)
    else:
        exe = "adb.exe" if os.name == "nt" else "adb"
        candidates.append(str(bundle / "platform-tools" / exe))
        candidates.append(exe)
    for cand in candidates:
        p = Path(cand)
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError(
        "adb is missing. Install Android Platform Tools (e.g. 'sudo apt install adb' on Debian/Ubuntu), "
        "add adb to PATH, or specify --adb."
    )


def find_python(explicit: Optional[str]) -> str:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(explicit)
        if found:
            return found
        raise RuntimeError(f"Python executable not found: {explicit}")
    return sys.executable


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def ensure_python_packages(python_path: str, packages: List[Tuple[str, str]], bundle: Path = BUNDLE) -> str:
    """Ensure Python modules are importable; create a local .venv on PEP 668 systems if needed."""
    def has_all(py: str) -> bool:
        code = "; ".join(f"import {mod}" for mod, _ in packages)
        return subprocess.run([py, "-c", code], capture_output=True).returncode == 0

    if has_all(python_path):
        return python_path

    venv_dir = bundle / ".venv"
    venv_py = _venv_python(venv_dir)
    if venv_py.is_file() and has_all(str(venv_py)):
        return str(venv_py)

    # Create or reuse bundle-local .venv so PEP 668 externally-managed Linux systems work cleanly.
    if not venv_py.is_file():
        print(f"Creating local Python virtual environment: {venv_dir}", flush=True)
        try:
            run_checked([python_path, "-m", "venv", str(venv_dir)], "Could not create Python virtual environment")
        except RuntimeError as err:
            raise RuntimeError(
                f"{err}\nOn Debian/Ubuntu, install python3-venv ('sudo apt install python3-venv')."
            ) from None

    pip_pkgs = [pkg for mod, pkg in packages if subprocess.run([str(venv_py), "-c", f"import {mod}"], capture_output=True).returncode != 0]
    if pip_pkgs:
        print(f"Installing Python dependencies into {venv_dir}: {', '.join(pip_pkgs)}", flush=True)
        run_checked([str(venv_py), "-m", "pip", "install", "--quiet", *pip_pkgs],
                    f"Could not install Python dependencies ({', '.join(pip_pkgs)})")
    if not has_all(str(venv_py)):
        raise RuntimeError(f"Dependencies still missing after install into {venv_dir}")
    return str(venv_py)


def resolve_config_adb_public_key(config_file: Optional[Path]) -> Optional[Path]:
    if not config_file or not config_file.is_file():
        return None
    resolved_cfg = config_file.resolve()
    settings = json.loads(resolved_cfg.read_text(encoding="utf-8-sig"))
    if not isinstance(settings, dict):
        return None
    adb_cfg = settings.get("adb")
    if not isinstance(adb_cfg, dict):
        return None
    raw_key = str(adb_cfg.get("public_key_file", "") or "").strip()
    if not raw_key:
        return None
    key_path = Path(raw_key).expanduser()
    candidate = key_path if key_path.is_absolute() else (resolved_cfg.parent / key_path)
    if not candidate.is_file():
        raise RuntimeError(f"ADB public key configured in {resolved_cfg} was not found: {candidate}")
    return candidate.resolve()


def get_host_adb_public_key(adb_path: str, home_dir: Optional[Path] = None) -> Path:
    home = home_dir or Path.home()
    key_dir = home / ".android"
    priv = key_dir / "adbkey"
    pub = key_dir / "adbkey.pub"
    if priv.is_file() and pub.is_file():
        print(f"Using the existing public ADB key: {pub}", flush=True)
        return pub
    if priv.exists() or pub.exists():
        raise RuntimeError(
            f"The ADB key pair in {key_dir} is incomplete. Restore the missing file or pass --adb-public-key."
        )
    staging = key_dir / f".crumpet-keygen-{uuid.uuid4().hex}"
    staging.mkdir(parents=True, exist_ok=False)
    staged_priv = staging / "adbkey"
    staged_pub = staging / "adbkey.pub"
    try:
        run_checked([adb_path, "keygen", str(staged_priv)], "Could not generate the ADB key pair")
        if not staged_priv.is_file() or not staged_pub.is_file():
            raise RuntimeError("ADB keygen did not produce both key files.")
        os.replace(staged_priv, priv)
        os.replace(staged_pub, pub)
    finally:
        for p in (staged_priv, staged_pub):
            if p.exists():
                p.unlink()
        if staging.exists():
            staging.rmdir()
    print(f"Created an ADB key pair. Public key: {pub}", flush=True)
    return pub


def parse_adb_devices(listing: str) -> List[Tuple[str, str]]:
    devices: List[Tuple[str, str]] = []
    for line in listing.splitlines():
        m = re.match(r"^(\S+)\s+(recovery|sideload|device|offline|unauthorized|bootloader)(?:\s|$)", line)
        if m:
            devices.append((m.group(1), m.group(2)))
    return devices


def get_adb_devices(adb_path: str) -> List[Tuple[str, str]]:
    listing = run_checked([adb_path, "devices"], "Could not read the ADB device list")
    return parse_adb_devices(listing)


def wait_for_recovery(adb_path: str) -> str:
    while True:
        devices = get_adb_devices(adb_path)
        if len(devices) == 1 and devices[0][1] == "recovery":
            return devices[0][0]
        if len(devices) > 1:
            summary = ", ".join(f"{serial} ({state})" for serial, state in devices)
            print(f"Multiple ADB devices found: {summary}.", flush=True)
            print('Keep only the target Dot connected (or run "adb disconnect <ip:port>" for stale network devices).', flush=True)
        elif len(devices) == 1:
            print(f"ADB reports '{devices[0][1]}'. Waiting for RAM recovery in normal recovery mode.", flush=True)
        else:
            print("ADB cannot see the Dot. Check that RAM recovery is running and USB permissions/drivers are working.", flush=True)
        ans = input("Press Enter to check again, or Q to quit: ").strip()
        if ans.lower() == "q":
            raise RuntimeError("Cancelled.")


def detect_linux_fastboot_sysfs(sysfs_root: Path = Path("/sys/bus/usb/devices"), dev_root: Path = Path("/dev/bus/usb")) -> Tuple[bool, Optional[Path], bool]:
    """Scan Linux USB sysfs for 0bb4:0c01. Returns (found, devnode, readable_and_writable)."""
    if not sysfs_root.is_dir():
        return False, None, False
    for entry in sorted(sysfs_root.iterdir()):
        vid_file = entry / "idVendor"
        pid_file = entry / "idProduct"
        if not (vid_file.is_file() and pid_file.is_file()):
            continue
        try:
            vid = vid_file.read_text(encoding="ascii").strip().lower()
            pid = pid_file.read_text(encoding="ascii").strip().lower()
        except OSError:
            continue
        if vid == f"{FASTBOOT_VID:04x}" and pid == f"{FASTBOOT_PID:04x}":
            bus_file = entry / "busnum"
            dev_file = entry / "devnum"
            devnode: Optional[Path] = None
            rw_ok = True
            if bus_file.is_file() and dev_file.is_file():
                try:
                    busnum = int(bus_file.read_text(encoding="ascii").strip())
                    devnum = int(dev_file.read_text(encoding="ascii").strip())
                    devnode = dev_root / f"{busnum:03d}" / f"{devnum:03d}"
                    if devnode.exists():
                        rw_ok = os.access(devnode, os.R_OK | os.W_OK)
                except (OSError, ValueError):
                    pass
            return True, devnode, rw_ok
    return False, None, False


def check_fastboot_interface(python_path: str) -> bool:
    if sys.platform.startswith("linux"):
        found, devnode, rw_ok = detect_linux_fastboot_sysfs()
        if not found:
            print("Linux cannot see the Crumpet Fastboot USB device (0bb4:0c01).", flush=True)
            return False
        print(f"Linux detects Crumpet Fastboot (0bb4:0c01){f' at {devnode}' if devnode else ''}.", flush=True)
        if not rw_ok:
            print("WARNING: Current user lacks read/write permission on the Fastboot USB device.", flush=True)
            print("Either run this script with sudo, or install a udev rule:", flush=True)
            print('  echo \'SUBSYSTEM=="usb", ATTR{idVendor}=="0bb4", ATTR{idProduct}=="0c01", MODE="0666"\' | sudo tee /etc/udev/rules.d/51-crumpet-fastboot.rules', flush=True)
            print("  sudo udevadm control --reload-rules && sudo udevadm trigger", flush=True)
        return True

    # Fallback (macOS / other): probe via PyUSB
    probe = subprocess.run(
        [python_path, "-c",
         f"import usb.core; dev = usb.core.find(idVendor=0x{FASTBOOT_VID:04x}, idProduct=0x{FASTBOOT_PID:04x}); raise SystemExit(0 if dev else 1)"],
        capture_output=True,
    )
    if probe.returncode == 0:
        print("Detected Crumpet Fastboot USB device (0bb4:0c01).", flush=True)
        return True
    print("Cannot see the Crumpet Fastboot USB device (0bb4:0c01).", flush=True)
    return False


def ensure_donor_bootchain(python_path: str, args: argparse.Namespace, bundle: Path = BUNDLE) -> Path:
    donor_tool = str(bundle / "tools/donor_ota.py")
    cache_dir = bundle / "donor-cache"
    if args.donor_dir:
        resolved = args.donor_dir.resolve()
        run_checked([python_path, donor_tool, "--check", str(resolved)], f"Donor directory is invalid: {resolved}")
        return resolved
    if args.donor_ota:
        resolved_ota = args.donor_ota.resolve()
        print(f"Extracting and verifying NS6548/3252 donor bootchain components from {resolved_ota}.", flush=True)
        run_checked([python_path, donor_tool, "--ota", str(resolved_ota), "--out", str(cache_dir)],
                    "Could not extract verified NS6548/3252 donor files from the specified OTA")
        return cache_dir
    if subprocess.run([python_path, donor_tool, "--check", str(cache_dir)], capture_output=True).returncode == 0:
        print(f"Using cached NS6548/3252 donor components from {cache_dir}.", flush=True)
        return cache_dir
    if args.download_donor:
        print("Downloading verified Fire OS 6.5.4.8 (NS6548/3252) donor bootchain components (~2.2 MiB) from Amazon CDN.", flush=True)
        run_checked([python_path, donor_tool, "--download", "--out", str(cache_dir)],
                    "Could not download verified NS6548/3252 donor files")
        return cache_dir

    print("The bootchain patch needs two signed Fire OS 6.5.4.8 (NS6548/3252) donor components (~2.2 MiB),", flush=True)
    print("which are not bundled in this repository and will be cached locally under donor-cache.", flush=True)
    while True:
        choice = input("Download from Amazon's official Fire OS 6.5.4.8 OTA CDN? Enter/Y = Download, path = Local NS6548 OTA file, N = Cancel: ").strip().strip('"').strip("'")
        if choice.lower() in ("n", "no"):
            raise RuntimeError("Cancelled: signed Fire OS 6.5.4.8 (NS6548/3252) donor components are required.")
        if choice.lower() in ("", "y", "yes"):
            print("Downloading verified Fire OS 6.5.4.8 (NS6548/3252) donor bootchain components (~2.2 MiB)...", flush=True)
            run_checked([python_path, donor_tool, "--download", "--out", str(cache_dir)],
                        "Could not download verified NS6548/3252 donor files")
            return cache_dir
        ota_path = Path(choice).expanduser()
        if ota_path.is_file():
            print(f"Extracting verified NS6548/3252 donor components from {ota_path.resolve()}...", flush=True)
            run_checked([python_path, donor_tool, "--ota", str(ota_path.resolve()), "--out", str(cache_dir)],
                        "Could not extract verified NS6548/3252 donor files from that file")
            return cache_dir
        print(f"File not found: {choice}", flush=True)


def validate_mode_flags(args: argparse.Namespace) -> None:
    if args.bootchain_only and args.root_adb:
        raise RuntimeError("--bootchain-only and --root-adb cannot be combined.")
    if args.bootchain_only and (args.images or (args.config and args.config != "-")):
        raise RuntimeError("--bootchain-only cannot be combined with --images or --config.")
    if args.root_adb and args.images:
        raise RuntimeError("--root-adb cannot be combined with --images.")
    if args.usb_only and not args.root_adb:
        raise RuntimeError("--usb-only can only be used together with --root-adb.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, help="Directory containing boot.img and system.img (Mode 1)")
    parser.add_argument("--config", help="Path to echomuse-install.json, or '-' to skip JSON")
    parser.add_argument("--python", help="Python 3.9+ executable path")
    parser.add_argument("--adb", help="Path to adb executable")
    parser.add_argument("--libusb-dir", type=Path, help="Optional directory containing libusb library")
    parser.add_argument("--donor-dir", type=Path, help="Directory with verified NS6548 donor files (and zImage-dtb)")
    parser.add_argument("--donor-ota", type=Path, help="Local Fire OS 6.5.4.8 (NS6548/3252) OTA file for Crumpet bootchain")
    parser.add_argument("--recovery-ota", type=Path, help="Local Fire OS 6574.1 (NS65741/8149) OTA file for recovery kernel")
    parser.add_argument("--adb-public-key", type=Path, help="Public ADB key (adbkey.pub) for Mode 3")
    parser.add_argument("--download-donor", action="store_true", help="Auto-download NS6548 donor ranges (~2.2 MiB)")
    parser.add_argument("--bootchain-only", action="store_true", help="Mode 2: install/verify bootchain patch only")
    parser.add_argument("--root-adb", action="store_true", help="Mode 3: install bootchain patch + FireOS Root-ADB (USB + WLAN)")
    parser.add_argument("--usb-only", action="store_true", help="With --root-adb: enable USB Root-ADB only (disable tcp/5555)")
    parser.add_argument("--check-only", action="store_true", help="Validate tools, bundle files, and inputs offline")
    return parser


def detect_fastboot_board(python_path: str, args: argparse.Namespace, bundle: Path = BUNDLE) -> str:
    """Read the connected Fastboot board without modifying the device."""
    cmd = [python_path, str(bundle / "tools/run_crumpet_fastboot.py"), "--detect-board"]
    if args.libusb_dir:
        cmd += ["--libusb-dir", str(args.libusb_dir.resolve())]
    raw = run_checked(cmd, "Could not identify the connected Fastboot device")
    try:
        info = json.loads(raw)
        board = info["board"]
    except (ValueError, KeyError, TypeError) as error:
        raise RuntimeError(f"Could not parse Fastboot board detection result: {raw}") from error
    if board not in SUPPORTED_BOARDS:
        raise RuntimeError(f"Unsupported Fastboot board: {board!r}")
    return board


def ensure_recovery_bundle(python_path: str, args: argparse.Namespace, board: str = "crumpet", bundle: Path = BUNDLE) -> Path:
    """Return path to a ready Fastboot RAM recovery bundle, assembling it on demand from
    assets/recovery/crumpet-initramfs.cpio.gz + Amazon OTA zImage-dtb when not prebuilt."""
    if board not in RECOVERY_BUNDLE_BY_BOARD:
        raise RuntimeError(f"Unsupported board: {board!r}")
    candidates = RECOVERY_BUNDLE_BY_BOARD[board]
    initramfs = bundle / INITRAMFS_ASSET
    profile_path = bundle / "assets/bootchain/profile.json"
    expected_kernel_sha = None
    if profile_path.is_file():
        try:
            expected_kernel_sha = json.loads(profile_path.read_text(encoding="utf-8")).get("recovery_kernel_ota", {}).get("boot_kernel_sha256")
        except (OSError, ValueError):
            expected_kernel_sha = None
    expected_ramdisk_sha = hashlib.sha256(initramfs.read_bytes()).hexdigest() if initramfs.is_file() else None
    for name in candidates:
        cand = bundle / name
        meta_path = cand.with_suffix(".json")
        if cand.is_file() and meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
                raw_product = meta.get("target_product")
                manifest_product = raw_product.strip().lower() if isinstance(raw_product, str) else ""
                if (
                    manifest_product == board
                    and (not expected_kernel_sha or meta.get("kernel_sha256") == expected_kernel_sha)
                    and (not expected_ramdisk_sha or meta.get("ramdisk_sha256") == expected_ramdisk_sha)
                ):
                    return cand
                print(f"Cached {name} does not match current release assets; rebuilding.", flush=True)
            except (OSError, ValueError):
                print(f"Cached {name} manifest is invalid; rebuilding.", flush=True)
    if not initramfs.is_file():
        raise RuntimeError(
            f"Missing RAM recovery bundle ({candidates[0]}) and initramfs asset "
            f"({INITRAMFS_ASSET}). Extract the complete release archive."
        )
    donor_tool = str(bundle / "tools/donor_ota.py")
    cache_dir = bundle / "donor-cache"
    kernel_path = cache_dir / "zImage-dtb"
    recovery_ota = getattr(args, "recovery_ota", None)
    if args.donor_dir:
        resolved_dir = args.donor_dir.resolve()
        if (resolved_dir / "zImage-dtb").is_file():
            kernel_path = resolved_dir / "zImage-dtb"
            run_checked([python_path, donor_tool, "--check", str(resolved_dir), "--kernel-only"],
                        f"Stock kernel in donor directory is invalid: {kernel_path}")
        elif recovery_ota:
            print(f"Extracting verified Fire OS 6.5.7.4 stock kernel (zstd SquashFS) from {recovery_ota.resolve()}...", flush=True)
            run_checked([python_path, donor_tool, "--ota", str(recovery_ota.resolve()), "--out", str(cache_dir), "--kernel-only"],
                        "Could not extract verified stock kernel from --recovery-ota")
        else:
            raise RuntimeError(
                f"Donor directory ({resolved_dir}) is missing zImage-dtb (Fire OS 6574.1 recovery kernel). "
                "Add zImage-dtb to --donor-dir or pass --recovery-ota."
            )
    elif subprocess.run([python_path, donor_tool, "--check", str(cache_dir), "--kernel-only"],
                        capture_output=True).returncode == 0:
        pass
    elif recovery_ota or (board == "doebrite" and args.donor_ota):
        ota_src = (recovery_ota or args.donor_ota).resolve()
        print(f"Extracting verified Fire OS 6.5.7.4 stock kernel (zstd SquashFS) from {ota_src}...", flush=True)
        run_checked([python_path, donor_tool, "--ota", str(ota_src), "--out", str(cache_dir), "--kernel-only"],
                    "Could not extract verified stock kernel from the specified OTA")
    elif args.donor_ota:
        raise RuntimeError(
            "Offline Crumpet installs require two separate OTAs: pass --recovery-ota <NS65741-OTA.bin> "
            "for the recovery kernel alongside --donor-ota <NS6548-OTA.bin> for the Crumpet bootchain donor."
        )
    else:
        print("Downloading verified Fire OS 6.5.7.4 stock kernel (~6.6 MiB, zstd SquashFS) from Amazon OTA CDN...", flush=True)
        run_checked([python_path, donor_tool, "--download", "--out", str(cache_dir), "--kernel-only"],
                    "Could not download verified stock kernel from Amazon OTA CDN")
    python_path = ensure_python_packages(python_path, [("keystone", "keystone-engine")], bundle)
    out_bundle = bundle / candidates[0]
    print(f"Assembling RAM recovery bundle locally: {out_bundle.name}", flush=True)
    run_checked([
        python_path, str(bundle / "tools/build_crumpet_fastboot.py"),
        "--kernel", str(kernel_path),
        "--ramdisk", str(initramfs),
        "--slot", "b",
        "--board", board,
        "--lk-loader",
        "--output", str(out_bundle),
    ], "Could not build Fastboot RAM recovery bundle")
    if board == "crumpet":
        run_checked([
            python_path, str(bundle / "tools/device_data.py"),
            "--bundle", str(out_bundle),
        ], "Could not instrument Fastboot RAM recovery bundle for device-data capture")
    return out_bundle


def run_wizard(args: argparse.Namespace, bundle: Path = BUNDLE) -> None:
    step = "Bundle"
    try:
        for rel in REQUIRED_BUNDLE_FILES:
            if not (bundle / rel).is_file():
                raise RuntimeError(f"Missing bundle file: {rel}. Extract the entire ZIP into one directory.")
        has_prebuilt = any((bundle / n).is_file() and (bundle / n).with_suffix(".json").is_file()
                           for names in RECOVERY_BUNDLE_BY_BOARD.values() for n in names)
        if not has_prebuilt and not (bundle / INITRAMFS_ASSET).is_file():
            raise RuntimeError(
                f"Missing recovery bundle (crumpet-recovery.bin) or initramfs ({INITRAMFS_ASSET}). "
                "Extract the entire ZIP into one directory."
            )

        step = "Python and ADB"
        python_path = find_python(args.python)
        version = run_checked(
            [python_path, "-c", "import sys; print(sys.version.split()[0]); sys.exit(sys.version_info < (3, 9))"],
            "Python 3.9 or newer is required",
        )
        adb_path = find_adb(args.adb, bundle)
        run_checked([adb_path, "version"], "ADB could not start. Check Android Platform Tools installation")
        print(f"Python {version} and ADB are ready.", flush=True)

        step = "Installation mode"
        validate_mode_flags(args)
        if not args.bootchain_only and not args.root_adb and not args.images and not args.config:
            print("Installation mode:", flush=True)
            print("  1 - Bootchain patch + Boot/System images (default)", flush=True)
            print("  2 - Bootchain patch only (keep existing Boot/System slots untouched)", flush=True)
            print("  3 - Bootchain patch + FireOS Root-ADB (USB + WLAN, patches Boot from this Dot)", flush=True)
            while True:
                choice = input("Select mode: Enter/1 = Images, 2/B = Boot patch only, 3/R = FireOS Root-ADB, Q = Quit: ").strip().lower()
                if choice in ("q", "quit"):
                    raise RuntimeError("Cancelled.")
                if choice in ("", "1"):
                    break
                if choice in ("2", "b", "boot", "bootchain"):
                    args.bootchain_only = True
                    break
                if choice in ("3", "r", "root", "rootadb"):
                    args.root_adb = True
                    break

        resolved_config: Optional[Path] = None
        adb_key_args: List[str] = []
        root_adb_key: Optional[Path] = None

        if args.bootchain_only:
            print("Mode: Bootchain patch only. Boot/System slots, active slot, and Userdata will not be modified.", flush=True)
            if args.check_only:
                return
        elif args.root_adb:
            step = "Root-ADB assets and key"
            check_args = [python_path, str(bundle / "tools/patch_fireos_root_adb.py"), "--check-assets"]
            if args.adb_public_key:
                if not args.adb_public_key.is_file():
                    raise RuntimeError(f"ADB public key not found: {args.adb_public_key}")
                root_adb_key = args.adb_public_key.resolve()
                print(f"Using specified public ADB key: {root_adb_key}", flush=True)
            elif args.config != "-":
                cfg_candidate = Path(args.config).expanduser() if args.config else (bundle / "echomuse-install.json")
                if args.config and not cfg_candidate.is_file():
                    raise RuntimeError(f"JSON file not found: {args.config}")
                cfg_key = resolve_config_adb_public_key(cfg_candidate)
                if cfg_key:
                    root_adb_key = cfg_key
                    print(f"Using public ADB key from {cfg_candidate.name}: {root_adb_key}", flush=True)
            if root_adb_key:
                check_args += ["--adb-public-key", str(root_adb_key)]
            asset_status = run_checked(check_args, "Root-ADB assets or ADB public key are invalid")
            transport = "USB only" if args.usb_only else "USB + WLAN (tcp/5555)"
            print(f"Mode: Bootchain patch + FireOS Root-ADB ({transport}). {asset_status}.", flush=True)
            if args.check_only:
                return
            if not root_adb_key:
                root_adb_key = get_host_adb_public_key(adb_path)
                run_checked(
                    [python_path, str(bundle / "tools/patch_fireos_root_adb.py"), "--check-assets", "--adb-public-key", str(root_adb_key)],
                    "Could not validate the selected public ADB key",
                )
        else:
            step = "Images and configuration"
            if not args.images:
                raw_img = input("Directory containing boot.img and system.img: ").strip().strip('"').strip("'")
                if not raw_img:
                    raise RuntimeError("Image directory is required.")
                args.images = Path(raw_img).expanduser()
            if not args.images.is_dir():
                raise RuntimeError(f"Image directory not found: {args.images}")
            args.images = args.images.resolve()
            if not args.config and not args.check_only:
                default_cfg = bundle / "echomuse-install.json"
                print(f"Press Enter to use {default_cfg}. Enter '-' to install images without data setup.", flush=True)
                raw_cfg = input("Path to the JSON file: ").strip().strip('"').strip("'")
                args.config = raw_cfg if raw_cfg else str(default_cfg)
            install_args = [python_path, str(bundle / "tools/install_slot.py"), "--images", str(args.images), "--adb", adb_path]
            if args.config and args.config != "-":
                cfg_p = Path(args.config).expanduser()
                if not cfg_p.is_file():
                    raise RuntimeError(f"JSON file not found: {args.config}")
                resolved_config = cfg_p.resolve()
                install_args += ["--config", str(resolved_config)]
            setup = run_checked(install_args + ["--check"], "Image files or configuration are missing or invalid")
            if setup == "EchoMuse data setup enabled":
                print("Both image files are present. Wi-Fi and the optional ADB key will be configured.", flush=True)
            else:
                print("Both image files are present. Data setup is disabled (write_data).", flush=True)
                print("Data setup must be enabled when installing a clean EchoMuse system for the first time.", flush=True)
            if args.check_only:
                return
            if setup == "EchoMuse data setup enabled" and resolved_config:
                settings = json.loads(resolved_config.read_text(encoding="utf-8-sig"))
                if not (settings.get("adb") or {}).get("public_key_file"):
                    while True:
                        kc = input("Authorize this PC for USB root ADB? Y = use or create its ADB key, Enter/N = skip: ").strip().lower()
                        if kc in ("", "y", "yes", "n", "no"):
                            break
                    if kc in ("y", "yes"):
                        step = "ADB key setup"
                        pub = get_host_adb_public_key(adb_path)
                        adb_key_args = ["--adb-public-key", str(pub)]
                        run_checked(install_args + adb_key_args + ["--check"], "Could not validate the selected public ADB key")

        step = "Fastboot and recovery"
        detected_board: Optional[str] = None
        devices = get_adb_devices(adb_path)
        if not any(state == "recovery" for _, state in devices):
            print("To enter Fastboot on the Dot:", flush=True)
            print("  1. Unplug the Dot from power.", flush=True)
            print("  2. Connect the Dot to this PC with a USB data cable.", flush=True)
            print("  3. Press and hold the Action button (dot button).", flush=True)
            print("  4. While holding the Action button, plug the power cable into the Dot.", flush=True)
            while True:
                choice = input("Press Enter to check Fastboot, R to check RAM recovery instead, or Q to quit: ").strip().lower()
                if choice == "q":
                    raise RuntimeError("Cancelled.")
                if choice in ("r", "t"):
                    break
                if check_fastboot_interface(python_path):
                    step = "Start RAM recovery"
                    python_path = ensure_python_packages(python_path, [("usb.core", "pyusb")], bundle)
                    detected_board = detect_fastboot_board(python_path, args, bundle)
                    print(f"Detected Fastboot board: {detected_board}.", flush=True)
                    recovery_bundle = ensure_recovery_bundle(python_path, args, detected_board, bundle)
                    runner_cmd = [
                        python_path,
                        str(bundle / "tools/run_crumpet_fastboot.py"),
                        "--bundle", str(recovery_bundle),
                        "--adb", adb_path,
                        "--execute",
                    ]
                    if args.libusb_dir:
                        runner_cmd += ["--libusb-dir", str(args.libusb_dir.resolve())]
                    print("Starting RAM recovery through Fastboot. Waiting for the USB ADB connection (up to 120 seconds).", flush=True)
                    run_checked(runner_cmd, "Could not start RAM recovery. Check USB permissions/driver and the starter output")
                    print("RAM recovery has started.", flush=True)
                    break
                print("Check the Action button and the USB data cable.", flush=True)

        serial = wait_for_recovery(adb_path)
        step = "Recovery and target slot"
        rec_cmd = [adb_path, "-s", serial, "shell"]
        device = run_checked(rec_cmd + ["getprop ro.product.device"], "Could not read the recovery device name")
        rec_ver = subprocess.run(rec_cmd + ["getprop ro.echo.recovery"], capture_output=True, text=True).stdout.strip()
        if device not in SUPPORTED_BOARDS or not rec_ver:
            raise RuntimeError(f"Unsupported recovery. Device: '{device}', Recovery: '{rec_ver}'.")
        if detected_board is not None and detected_board != device:
            raise RuntimeError(f"Recovery board '{device}' differs from detected Fastboot board '{detected_board}'.")
        board = device
        if board == "crumpet":
            run_checked(rec_cmd + ["test -x /sbin/crumpet-bootchain"],
                        "The bootchain helper is missing from RAM recovery. Start RAM recovery from the current ZIP")
        else:
            run_checked(rec_cmd + ["test -x /sbin/crumpet-rollback-mtd"],
                        "The rollback helper is missing from RAM recovery. Start RAM recovery from the current ZIP")
        if not args.bootchain_only and not args.root_adb:
            run_checked(rec_cmd + ["grep -q -- --raw /sbin/crumpet-flash.sh"],
                        "The slot helper is missing or older than this bundle. Start RAM recovery from the current ZIP")
        active = run_checked(rec_cmd + ["/sbin/crumpet-active-slot.sh"], "Could not read the active slot from misc")
        if active not in ("a", "b"):
            raise RuntimeError(f"Invalid active slot: '{active}'.")
        target = "B" if active == "a" else "A"

        root_adb_info: Optional[Dict] = None
        if args.root_adb:
            step = "Inspect FireOS slots for Root-ADB"
            inspect_raw = run_checked(
                [python_path, str(bundle / "tools/patch_fireos_root_adb.py"), "--adb", adb_path, "--serial", serial, "--inspect-json"],
                "Could not find a supported Stock FireOS system slot on this Dot",
            )
            root_adb_info = json.loads(inspect_raw)
            if root_adb_info.get("board") not in (None, board):
                raise RuntimeError("Root-ADB inspection board differs from the recovery board.")

        step = "Backup selection"
        print("Optional full partition backup, including both slots, Userdata, and device data.", flush=True)
        print("The backup contains personal data. It excludes raw NAND OOB/ECC data and the BBT area not exposed as a partition.", flush=True)
        while True:
            bc = input("Back up to the PC before installation? Enter/Y = Yes, N = No: ").strip().lower()
            if bc in ("", "y", "yes", "n", "no"):
                break
        full_backup_path: Optional[Path] = None
        if bc not in ("n", "no"):
            default_backup = bundle / f"private-backups/full-{uuid.uuid4().hex}"
            print(f"Press Enter to use {default_backup}", flush=True)
            raw_bk = input("New backup directory on the PC: ").strip().strip('"').strip("'")
            full_backup_path = Path(raw_bk).expanduser().resolve() if raw_bk else default_backup
            if full_backup_path.exists():
                raise RuntimeError("The backup destination already exists. Choose a new directory for each backup.")

        if args.bootchain_only:
            backup_path = bundle / f"private-backups/bootchain-{uuid.uuid4().hex}"
            print(f"Recovery {rec_ver}, active slot {active.upper()}. Board: {board}.", flush=True)
            print("Mode: Bootchain patch only.", flush=True)
            if board == "doebrite":
                print("Doebrite Chain-B: verifies the stock LK, converts the Boot0 GPT to independent 64 MiB boot_a/boot_b slots and verifies Successful=1 BCB.", flush=True)
                print("Preloader, TEE1, TEE2 and both LK copies stay untouched; no donor bootchain download is needed.", flush=True)
            else:
                print("The Preloader/TEE1 boot patch will be checked and installed if needed, including Action-button Fastboot.", flush=True)
                print("It uses the software dummy MEID EchoMuseDummyID1.", flush=True)
            print("Boot/System partitions, active slot selection, and Userdata will NOT be modified.", flush=True)
            print(f"Device-specific backups and logs: {backup_path}. Keep this directory private.", flush=True)
            if board == "doebrite":
                print("Original Boot0 GPT and lk_a are backed up before the first write. On failure, the attempted block is rolled back and verified.", flush=True)
            else:
                print("Original Boot0 and TEE1 are backed up before the first write. On failure, attempted blocks are rolled back and verified.", flush=True)
            if input("Type YES to install the bootchain patch, or anything else to cancel: ").strip().upper() != "YES":
                raise RuntimeError("Cancelled.")
        elif args.root_adb:
            assert root_adb_info is not None and root_adb_key is not None
            backup_path = bundle / f"private-backups/root-adb-{uuid.uuid4().hex}"
            root_target = str(root_adb_info["target_slot"]).upper()
            transport = "USB only" if args.usb_only else "USB + WLAN (tcp/5555)"
            print(f"Recovery {rec_ver}, active slot {active.upper()}. Board: {board}. Target Boot slot: {root_target}.", flush=True)
            if root_adb_info.get("fingerprint"):
                print(f"Detected FireOS on slot {root_target}: {root_adb_info['fingerprint']}", flush=True)
            print(root_adb_info["reason"], flush=True)
            print(f"Mode: Bootchain patch + FireOS Root-ADB ({transport}).", flush=True)
            print(f"Authorized host ADB public key: {root_adb_key} (ADB key authentication stays enabled; SELinux stays Enforcing).", flush=True)
            if board == "doebrite":
                print("Doebrite Chain-B: preloader, TEE1, TEE2 and LK stay stock; boot_<target> is wrapped into a local Chain-B boot container.", flush=True)
            else:
                print("The Preloader/TEE1 boot patch will be checked and installed if needed, including Action-button Fastboot.", flush=True)
                print("It uses the software dummy MEID EchoMuseDummyID1.", flush=True)
            print(f"Only boot_{root_adb_info['target_slot']} is patched from this Dot's own kernel and system files (0 writes to system and Userdata).", flush=True)
            print(f"Device-specific backups and logs: {backup_path}. Keep this directory private.", flush=True)
            if board == "doebrite":
                print(f"Original Boot0 GPT and boot_{root_adb_info['target_slot']} are backed up before writing and automatically rolled back on failure.", flush=True)
            else:
                print(f"Original Boot0, TEE1, and boot_{root_adb_info['target_slot']} are backed up before writing and automatically rolled back on failure.", flush=True)
            if input("Type YES to install Bootchain patch + FireOS Root-ADB, or anything else to cancel: ").strip().upper() != "YES":
                raise RuntimeError("Cancelled.")
        else:
            backup_path = bundle / f"private-backups/transaction-{uuid.uuid4().hex}"
            print(f"Recovery {rec_ver}, active slot {active.upper()}. Board: {board}. Target slot: {target}.", flush=True)
            if board == "doebrite":
                print("Doebrite Chain-B: preloader, TEE1, TEE2 and LK stay stock; Boot0 GPT is converted to independent 64 MiB slots.", flush=True)
                print("The target-slot boot.img is wrapped into a local Chain-B boot container before writing.", flush=True)
            else:
                print("The Preloader/TEE1 boot patch will be checked and installed if needed, including Action-button Fastboot.", flush=True)
                print("It uses the software dummy MEID EchoMuseDummyID1.", flush=True)
            print(f"Device-specific backups and logs: {backup_path}. Keep this directory private.", flush=True)
            print("A mandatory rollback snapshot of the affected areas will be created before the first installation write.", flush=True)
            print("On failure, the prior bootchain, target-slot Boot/System data, and previous slot selection will be restored.", flush=True)
            print("Boot retry counters and newly written EchoMuse Wi-Fi/ADB settings will not be reset.", flush=True)
            print(f"Files from {args.images} will overwrite Boot and System in slot {target}. That slot will then be activated.", flush=True)
            if input("Type YES to flash, or anything else to cancel: ").strip().upper() != "YES":
                raise RuntimeError("Cancelled.")

        step = "Boot patch"
        now = get_adb_devices(adb_path)
        if len(now) != 1 or now[0] != (serial, "recovery"):
            raise RuntimeError("The ADB connection has changed.")
        if run_checked(rec_cmd + ["/sbin/crumpet-active-slot.sh"], "Could not read the active slot again") != active:
            raise RuntimeError("The active slot has changed since the preview.")

        if full_backup_path:
            step = "Full partition backup"
            print(f"Backing up all visible NAND partitions to the PC: {full_backup_path}", flush=True)
            rc = subprocess.run([
                python_path, str(bundle / "tools/backup_device.py"),
                "--adb", adb_path, "--serial", serial, "--output", str(full_backup_path),
            ]).returncode
            if rc != 0:
                raise RuntimeError("The full partition backup failed. Installation stopped. Check manifest.json in the backup directory.")

        step = "Prepare boot patch"
        if board == "crumpet":
            python_path = ensure_python_packages(python_path, [("keystone", "keystone-engine")], bundle)
            donor_cache_path = ensure_donor_bootchain(python_path, args, bundle)
        else:
            if not args.bootchain_only:
                python_path = ensure_python_packages(python_path, [("keystone", "keystone-engine")], bundle)
            donor_cache_path = None

        if args.bootchain_only:
            step = "Bootchain patch installation"
            if board == "doebrite":
                cmd = [
                    python_path, str(bundle / "tools/doebrite_bootchain.py"),
                    "--adb", adb_path, "--serial", serial,
                    "--work", str(backup_path),
                    "--ensure", "--execute", "--yes",
                ]
            else:
                cmd = [
                    python_path, str(bundle / "tools/install_bootchain.py"),
                    "--adb", adb_path, "--serial", serial,
                    "--work", str(backup_path), "--donor-dir", str(donor_cache_path),
                    "--ensure", "--dummy-meid", "--execute", "--yes",
                ]
            rc = subprocess.run(cmd).returncode
            if rc != 0:
                raise RuntimeError(
                    f"Bootchain patch installation failed. Check the message above and events.jsonl in {backup_path}. "
                    "Keep RAM recovery powered if rollback is incomplete."
                )
            step = "Finish and poweroff"
            rc = subprocess.run([
                python_path, str(bundle / "tools/finish_install.py"),
                "--adb", adb_path, "--serial", serial,
            ]).returncode
            if rc != 0:
                raise RuntimeError("Bootchain patch succeeded, but unmount/poweroff failed. Check RAM recovery before disconnecting power.")
            print("Bootchain patch is installed and verified. Boot/System slots were not modified and writable NAND filesystems are unmounted.", flush=True)
            print("Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.", flush=True)
        elif args.root_adb:
            assert root_adb_info is not None and root_adb_key is not None
            step = "Bootchain patch + FireOS Root-ADB installation"
            cmd = [
                python_path, str(bundle / "tools/patch_fireos_root_adb.py"),
                "--adb", adb_path, "--serial", serial,
                "--adb-public-key", str(root_adb_key),
                "--expect-active-slot", active,
                "--expect-target-slot", str(root_adb_info["target_slot"]),
                "--work", str(backup_path),
                "--execute", "--yes",
            ]
            if donor_cache_path is not None:
                cmd += ["--donor-dir", str(donor_cache_path)]
            if args.usb_only:
                cmd.append("--usb-only")
            rc = subprocess.run(cmd).returncode
            if rc != 0:
                raise RuntimeError(
                    f"FireOS Root-ADB installation failed. Check the rollback message above and events.jsonl in {backup_path}. "
                    "Keep RAM recovery powered if rollback is incomplete."
                )
            transport = "USB" if args.usb_only else "USB + WLAN (tcp/5555)"
            print(f"Bootchain patch and FireOS Root-ADB ({transport}) are installed and verified on slot {str(root_adb_info['target_slot']).upper()}.", flush=True)
            print("System and Userdata were not modified, and writable NAND filesystems are unmounted.", flush=True)
            print("Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.", flush=True)
        else:
            step = f"Installation with rollback protection in slot {target}"
            cmd = [
                python_path, str(bundle / "tools/install_transaction.py"),
                "--images", str(args.images), "--adb", adb_path, "--serial", serial,
                "--expect-active-slot", active, "--work", str(backup_path),
            ]
            if donor_cache_path is not None:
                cmd += ["--donor-dir", str(donor_cache_path)]
            if resolved_config:
                cmd += ["--config", str(resolved_config)]
            cmd += adb_key_args
            rc = subprocess.run(cmd).returncode
            if rc != 0:
                raise RuntimeError(
                    f"Installation failed. Check the rollback message above and transaction.json in {backup_path}. "
                    "Keep RAM recovery powered if rollback is incomplete."
                )
            print(f"Slot {target} is installed and active. Writes are complete and writable NAND filesystems are unmounted.", flush=True)
            print("Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.", flush=True)
    except Exception as exc:
        raise WizardError(step, str(exc)) from exc


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        run_wizard(args)
        return 0
    except WizardError as err:
        print(f"{err.step}: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
