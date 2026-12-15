#!/usr/bin/env python3
"""Package an OEM-free Echo MT8167 RAM Recovery & Host Installer release ZIP.

This produces a tiny, self-contained archive
containing zero Amazon firmware binaries: on first run, the host installer
fetches the verified Fire OS 6574.1 (NS65741/8149) recovery kernel (zImage-dtb,
zstd SquashFS + crumpet/doebrite PVT DTBs) and, for the Crumpet bootchain,
the NS6548/3252 donor components directly from Amazon's official OTA CDN via
HTTP Range requests, then assembles the RAM recovery bundle locally.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
import build_crumpet_fastboot as fb  # noqa: E402

HOST_TOOLS = (
    "run_crumpet_fastboot.py",
    "doebrite_bootchain.py",
    "doebrite_stage2.S",
    "lk_fastboot.py",
    "build_crumpet_fastboot.py",
    "lk_stage_loader.py",
    "lk_stage_loader.S",
    "lk_stage_minimal.py",
    "lk_stage_minimal.S",
    "install_bootchain.py",
    "build_bootchain.py",
    "device_data.py",
    "firmware_formats.py",
    "firmware_profile.py",
    "firmware_dtb.py",
    "donor_ota.py",
    "slot_loader.py",
    "lk_bootargs.py",
    "sepolicy_patch.py",
    "patch_fireos_root_adb.py",
    "install_slot.py",
    "install_transaction.py",
    "backup_device.py",
    "finish_install.py",
    "install_crumpet.py",
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def package_release(initramfs: Path, output_dir: Path, name: str = "echo-mt8167-installer") -> Path:
    initramfs = initramfs.resolve()
    raw_gz = initramfs.read_bytes()
    raw_cpio = gzip.decompress(raw_gz)
    entries = {entry_name: raw_cpio[off:off + sz] for entry_name, off, sz in fb.cpio_entries(raw_cpio)}

    for required in ("sbin/crumpet-bootchain", "sbin/crumpet-rollback-mtd", "sbin/crumpet-rollback-ubi"):
        if required not in entries or entries[required][:4] != b"\x7fELF":
            raise ValueError(f"Initramfs is missing valid ELF binary: {required}")

    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pkg-echo-mt8167-", dir=output_dir) as tmp:
        pkg = Path(tmp) / "stage"
        (pkg / "tools").mkdir(parents=True)
        (pkg / "tests").mkdir(parents=True)
        (pkg / "assets" / "recovery").mkdir(parents=True)
        (pkg / "assets" / "rollback").mkdir(parents=True)

        for tool in HOST_TOOLS:
            shutil.copy2(REPO / "tools" / tool, pkg / "tools" / tool)
        shutil.copy2(REPO / "tools" / "echomuse-install.example.json", pkg / "echomuse-install.json")
        shutil.copy2(REPO / "tools" / "Install-Crumpet.ps1", pkg / "Install-Crumpet.ps1")
        shutil.copy2(REPO / "tools" / "install-crumpet.sh", pkg / "install-crumpet.sh")
        try:
            (pkg / "install-crumpet.sh").chmod(0o755)
        except OSError:
            pass

        for subdir in ("bootchain", "root-adb"):
            shutil.copytree(REPO / "assets" / subdir, pkg / "assets" / subdir)

        # Mini-Linux initramfs (100% open-source, no Amazon binaries)
        shutil.copy2(initramfs, pkg / "assets" / "recovery" / "crumpet-initramfs.cpio.gz")

        # Extract verified rollback helpers + recovery-tools.json directly from the initramfs
        rollback_hashes = {}
        for helper in ("crumpet-rollback-mtd", "crumpet-rollback-ubi"):
            blob = entries[f"sbin/{helper}"]
            (pkg / "assets" / "rollback" / helper).write_bytes(blob)
            rollback_hashes[helper] = _sha256(blob)
        (pkg / "assets" / "rollback" / "tools.json").write_text(
            json.dumps(rollback_hashes, indent=2) + "\n", encoding="utf-8"
        )
        (pkg / "recovery-tools.json").write_text(
            json.dumps({
                "initramfs_sha256": _sha256(raw_gz),
                "crumpet-bootchain_sha256": _sha256(entries["sbin/crumpet-bootchain"]),
            }, indent=2) + "\n",
            encoding="utf-8",
        )

        # Tests, docs, notices, requirements
        for test_file in (REPO / "tests").iterdir():
            if test_file.is_file():
                shutil.copy2(test_file, pkg / "tests" / test_file.name)
        for doc in ("README.md", "NOTICE", "requirements.txt"):
            src_doc = REPO / doc
            if src_doc.is_file():
                shutil.copy2(src_doc, pkg / doc)

        archive_base = output_dir / f"{name}.new"
        archive_path = Path(shutil.make_archive(str(archive_base), "zip", str(pkg)))
        final_zip = output_dir / f"{name}.zip"
        archive_path.replace(final_zip)
        final_sha = final_zip.with_suffix(".zip.sha256")
        final_sha.write_text(f"{_sha256(final_zip.read_bytes())}  {final_zip.name}\n", encoding="utf-8")
        return final_zip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initramfs", required=True, type=Path, help="Built crumpet-initramfs.cpio.gz")
    parser.add_argument("--output", required=True, type=Path, help="Output directory for ZIP + SHA256")
    parser.add_argument("--name", default="echo-mt8167-installer", help="Archive base name")
    args = parser.parse_args(argv)
    zip_path = package_release(args.initramfs, args.output, name=args.name)
    print(f"PACKAGED {zip_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
