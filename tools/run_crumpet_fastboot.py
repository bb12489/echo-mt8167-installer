#!/usr/bin/env python3
"""Start a self-contained Echo MT8167 RAM recovery bundle from stock locked LK Fastboot.

--check performs only read-only Fastboot gates. --execute downloads to RAM and
enters the handoff selected by the manifest through lk_fastboot.py. There is
no crumpet.py import, no baseline payload, no BROM, no flash/unlock and no
persistent operation.

Examples (with adb on PATH):
    py tools/run_crumpet_fastboot.py --bundle out/crumpet-recovery.bin --check
    py tools/run_crumpet_fastboot.py --bundle out/crumpet-recovery.bin --execute

Use --adb C:/path/to/adb.exe if the executable is not on PATH. The device must
already be in the documented Fastboot mode on the test unit.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

import usb.backend.libusb1

import lk_fastboot as lk


def adb_environment():
    env = dict(__import__("os").environ)
    env.setdefault("ADB_MDNS", "0")
    return env


def adb_read(adb, serial, *arguments):
    completed = subprocess.run([adb, "-s", serial, *arguments], capture_output=True,
                               text=True, timeout=12, env=adb_environment(), check=False)
    return {"returncode": completed.returncode,
            "stdout": completed.stdout.strip(), "stderr": completed.stderr.strip()}


def adb_devices(adb):
    completed = subprocess.run([adb, "devices", "-l"], capture_output=True,
                               text=True, timeout=12, env=adb_environment(), check=False)
    if completed.returncode != 0 or not completed.stdout.startswith("List of devices attached"):
        raise RuntimeError(completed.stderr.strip() or completed.stdout.strip())
    rows = []
    for line in completed.stdout.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 2:
            continue
        row = {"serial": fields[0], "state": fields[1]}
        for field in fields[2:]:
            if ":" in field:
                key, value = field.split(":", 1)
                row[key] = value
        rows.append(row)
    return rows


def load_bundle(path):
    path = path.resolve()
    metadata = json.loads(path.with_suffix(".json").read_text(encoding="utf-8-sig"))
    payload = path.read_bytes()
    if metadata["persistent_operations"]:
        raise ValueError("Refusing bundle with persistent_operations")
    if len(payload) != metadata["bundle_size"]:
        raise ValueError("Bundle length differs from manifest")
    if hashlib.sha256(payload).hexdigest() != metadata["bundle_sha256"]:
        raise ValueError("Bundle SHA-256 differs from manifest")
    if "entry_thumb" not in metadata:
        raise ValueError("Bundle manifest has no handoff entry")
    if int(metadata["entry_thumb"], 0) not in (lk.LOADER_ENTRY_THUMB, 0x45971001):
        raise ValueError(f"Unknown handoff entry: {metadata['entry_thumb']}")
    return payload, metadata


def wait_for_recovery(adb, expected_serial, expected_version, timeout_seconds):
    deadline = time.monotonic() + timeout_seconds
    observations = []
    last_failure = None
    while time.monotonic() < deadline:
        try:
            rows = adb_devices(adb)
            observations.append(rows)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            observations.append([{"error": str(exc)}])
            rows = []
        for row in rows:
            serial = row.get("serial", "")
            if row.get("state") != "recovery":
                continue
            dev_name = row.get("device")
            if dev_name and dev_name not in ("crumpet", "doebrite"):
                continue
            prod_name = row.get("product")
            if prod_name and prod_name not in ("crumpet", "doebrite", "crumpet-recovery", "doebrite-recovery"):
                continue
            if expected_serial and serial != expected_serial:
                continue
            props = adb_read(adb, serial, "shell", "getprop", "ro.echo.recovery")
            observations.append([{"props": props}])
            if props.get("returncode") == 0:
                version = props.get("stdout", "")
                if version and (not expected_version or version == expected_version):
                    return {"success": True, "serial": serial, "state": row["state"],
                            "product": row.get("product"), "recovery_version": version,
                            "device_row": row, "observation_count": len(observations)}
                if version:
                    return {"success": False, "error": "ADB identity matched but ro.echo.recovery did not",
                            "serial": serial, "expected_version": expected_version, "props": props}
            # Transient ADB/transport error: keep polling until the deadline.
            last_failure = {"serial": serial, "expected_version": expected_version, "props": props}
        time.sleep(1)
    if last_failure:
        return {"success": False, "error": "ADB identity matched but ro.echo.recovery did not respond successfully",
                **last_failure, "timeout_seconds": timeout_seconds, "observation_count": len(observations)}
    return {"success": False, "error": "No authorized Echo MT8167 RAM recovery ADB transport before timeout",
            "timeout_seconds": timeout_seconds, "expected_serial": expected_serial,
            "expected_version": expected_version, "observation_count": len(observations),
            "last_observation": observations[-1] if observations else []}



def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--detect-board", action="store_true", help="read-only Fastboot board detection")
    parser.add_argument("--adb", help="adb executable; defaults to PATH")
    parser.add_argument("--libusb-dir", type=Path, help="Directory containing the host libusb-1.0.dll")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--recovery-version", default="mini-1")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--log", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.detect_board and not (args.check or args.execute):
        parser.error("choose --check, --execute or --detect-board")
    selected_mode = "detect" if args.detect_board else ("check" if args.check else "execute")
    result = {"success": False, "mode": selected_mode,
              "bundle": str(args.bundle.resolve()) if args.bundle else None,
              "persistent_operations": []}
    dll_directory = None
    try:
        if args.libusb_dir:
            if os.name == "nt":
                dll_directory = os.add_dll_directory(str(args.libusb_dir.resolve()))
                library = args.libusb_dir.resolve() / "libusb-1.0.dll"
                if usb.backend.libusb1.get_backend(find_library=lambda name: str(library)) is None:
                    raise RuntimeError(f"Cannot load libusb from {library}")
            os.environ["PATH"] = str(args.libusb_dir.resolve()) + os.pathsep + os.environ.get("PATH", "")
        if args.detect_board:
            board, fastboot_info = lk.detect_board()
            result.update(success=True, board=board, fastboot=fastboot_info)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.bundle is None:
            raise RuntimeError("--bundle is required for --check/--execute")
        payload, metadata = load_bundle(args.bundle)
        result["bundle_sha256"] = metadata["bundle_sha256"]
        raw_product = metadata.get("target_product")
        expected_product = raw_product.strip().lower() if isinstance(raw_product, str) else ""
        if expected_product not in ("crumpet", "doebrite"):
            raise ValueError(f"Bundle manifest missing or unsupported target_product: {raw_product!r}")
        if args.check:
            device = lk.open_fastboot()
            try:
                result["fastboot"] = lk.gates(device, len(payload), expected_product=expected_product)
            finally:
                lk.close_fastboot(device)
            result["success"] = True
        else:
            handoff = lk.execute_bundle(payload, int(metadata["entry_thumb"], 0), expected_product=expected_product)
            result.update(handoff)
            if not handoff.get("success"):
                raise RuntimeError(f"Handoff failed during {handoff.get('phase')}: {handoff.get('detail')}")
            adb = args.adb or shutil.which("adb")
            if not adb:
                raise RuntimeError("adb executable not found; pass --adb")
            result["adb"] = wait_for_recovery(adb, args.serial, args.recovery_version, args.timeout)
            result["success"] = bool(result["adb"].get("success"))
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except Exception as exc:  # Host-side protocol/validation failure -> JSON result.
        result.update(success=False, error=type(exc).__name__, detail=str(exc))
        print(json.dumps(result, indent=2, ensure_ascii=False), file=sys.stderr)
    finally:
        if dll_directory is not None:
            dll_directory.close()
        if args.log:
            args.log.parent.mkdir(parents=True, exist_ok=True)
            args.log.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
