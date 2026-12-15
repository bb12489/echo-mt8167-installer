"""Separate host installer for the qualified Crumpet PVT bootchain.

Run after the supplied Fastboot bundle has started RAM recovery. Default: backup,
validate and build a reviewable plan only. --execute --yes enables NAND writes.
The original MEID read path is unqualified; --dummy-meid is an explicit test.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import struct
import subprocess
import zlib
from pathlib import Path

BLOCK = 0x40000
ROOT = Path(__file__).resolve().parents[1]
BACKEND = "/sbin/crumpet-bootchain"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_boot_layout(image, extra=None):
    """Validate the GPT's integrity and only the ranges actually used."""
    from firmware_profile import REQUIRED_PARTITIONS
    if len(image) != BLOCK:
        raise ValueError("wrong Boot0 size")
    header_size = struct.unpack_from("<I", image, 0x300c)[0]
    if not 92 <= header_size <= 4096:
        raise ValueError("invalid GPT header size")
    gpt = bytearray(image[0x3000:0x3000 + header_size])
    crc = struct.unpack_from("<I", gpt, 16)[0]
    struct.pack_into("<I", gpt, 16, 0)
    entries_lba, count, stride, entries_crc = struct.unpack_from("<QIII", gpt, 72)
    start = 0x2000 + entries_lba * 4096
    end = start + count * stride
    if (gpt[:8] != b"EFI PART" or struct.unpack_from("<I", gpt, 8)[0] != 0x10000
            or zlib.crc32(gpt) != crc or stride != 128 or count == 0
            or not 0x4000 <= start < end <= 0x8000):
        raise ValueError("invalid original GPT structure/CRC")
    entries = image[start:end]
    if zlib.crc32(entries) != entries_crc:
        raise ValueError("invalid original GPT CRC")
    ranges = []
    for offset in range(0, len(entries), stride):
        record = entries[offset:offset + stride]
        if record[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", record, 32)
        if first > last:
            raise ValueError("invalid GPT partition bounds")
        name = record[56:128].decode("utf-16le", errors="replace").split("\0", 1)[0]
        ranges.append((name, first * 4096, (last + 1) * 4096))
    for name, (address, size) in (REQUIRED_PARTITIONS | (extra or {})).items():
        if [(first, last) for label, first, last in ranges if label == name] != [(address, address + size)]:
            raise ValueError("unexpected GPT range: " + name)
        if any(label != name and first < address + size and last > address
               for label, first, last in ranges):
            raise ValueError("GPT partition overlaps required range: " + name)


def match_tee2_profile(tee2):
    """Verify TEE2 matches a pinned Crumpet firmware profile (ATF/TEE layout and hashes).

    slot_loader and firmware_bridge copy ATF and TEE at the matched profile's offsets
    (0xD600/0xDA00 for NS6571+, or 0xE600/0xEA00 for NS6561-NS6570) and hand them to
    the OEM preloader authentication routine. Any unpinned size or hash is refused with
    zero NAND writes to prevent an unconditional 'MJKF' auth halt.
    """
    from firmware_profile import STOCK_REF, get_stock_profiles
    expected_size = STOCK_REF["tee2_size"]
    if len(tee2) != expected_size:
        raise ValueError(f"unexpected TEE2 size: got {len(tee2):#x}, expected {expected_size:#x}")
    if len(tee2) < 0x200:
        raise ValueError("TEE2 atf container exceeds partition size")
    atf_magic, atf_dsize, atf_raw_name = struct.unpack_from("<II32s", tee2, 0)
    atf_name = atf_raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
    if atf_magic != 0x58881688 or atf_name != "atf":
        raise ValueError(
            f"unexpected TEE2 atf header at 0x0: magic={atf_magic:#x}, name={atf_name!r}"
        )
    tee_offset = 0x200 + atf_dsize
    if tee_offset + 0x200 > len(tee2):
        raise ValueError("TEE2 atf container exceeds partition size")
    tee_magic, tee_dsize, tee_raw_name = struct.unpack_from("<II32s", tee2, tee_offset)
    tee_name = tee_raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
    if tee_magic != 0x58881688 or tee_name != "tee":
        raise ValueError(
            f"unexpected TEE2 tee header at {tee_offset:#x}: magic={tee_magic:#x}, name={tee_name!r}"
        )
    tee_end = tee_offset + 0x200 + tee_dsize
    if tee_end > len(tee2):
        raise ValueError("TEE2 tee container exceeds partition size")

    profiles = get_stock_profiles()
    size_matches = [
        p for p in profiles
        if p["tee2_atf_offset"] == 0
        and p["tee2_atf_size"] == atf_dsize
        and p["tee2_tee_offset"] == tee_offset
        and p["tee2_tee_size"] == tee_dsize
    ]
    if not size_matches:
        supported = ", ".join(sorted({f"{p['tee2_atf_size']:#x}/{p['tee2_tee_size']:#x}" for p in profiles}))
        raise ValueError(
            f"unsupported TEE2 container sizes atf={atf_dsize:#x} tee={tee_dsize:#x} "
            f"(supported: {supported}; firmware era mismatch — update Stock Fire OS to NS6561+ "
            f"via Amazon OTA before installing; refusing bootchain writes)"
        )

    actual_atf_sha = sha(tee2[0:tee_offset])
    actual_tee_sha = sha(tee2[tee_offset:tee_end])
    atf_matches = [p for p in size_matches if p["tee2_atf_sha256"] == actual_atf_sha]
    if not atf_matches:
        raise ValueError(
            f"unsupported TEE2 atf container hash {actual_atf_sha} "
            f"(firmware era mismatch; update Stock Fire OS to NS6561+ via Amazon OTA "
            f"before installing; refusing bootchain writes)"
        )
    for prof in atf_matches:
        if prof["tee2_tee_sha256"] == actual_tee_sha:
            report = {
                "tee2_verified": True,
                "tee2_profile": prof["name"],
                "tee2_atf_size": prof["tee2_atf_size"],
                "tee2_tee_offset": prof["tee2_tee_offset"],
                "tee2_tee_size": prof["tee2_tee_size"],
                "tee2_atf_sha256": prof["tee2_atf_sha256"],
                "tee2_tee_sha256": prof["tee2_tee_sha256"],
            }
            return prof, report
    raise ValueError(
        f"unsupported TEE2 tee container hash {actual_tee_sha} "
        f"(expected {atf_matches[0]['tee2_tee_sha256']}; refusing bootchain writes)"
    )


def validate_tee2(tee2):
    """Verify TEE2 matches a pinned Crumpet profile and return the verification report."""
    _, report = match_tee2_profile(tee2)
    return report


def is_stock_bootchain(current, tee1, *, profile=None):
    """Return True iff Boot0 and the replaced TEE1 blocks match the qualified stock hashes."""
    from firmware_profile import STOCK_REF, TEE1_BLOCKS, get_stock_profiles
    validate_boot_layout(current)
    prof = profile if profile is not None else get_stock_profiles()[0]
    if (sha(current[:0x2000]) != STOCK_REF["boot0_brlyt_sha256"]
            or sha(current[0x8000:]) != prof["boot0_tail_sha256"]
            or len(tee1) != STOCK_REF["tee1_size"]):
        return False
    block_hashes = prof["tee1_blocks_sha256"]
    return all(sha(tee1[n * BLOCK:(n + 1) * BLOCK]) == block_hashes[str(n)] for n in TEE1_BLOCKS)


def device_preloader(current, tee1, donor=None, *, allow_patched=False, profile=None):
    import donor_ota
    from firmware_profile import STOCK_REF, get_stock_profiles
    validate_boot_layout(current)
    prof = profile if profile is not None else get_stock_profiles()[0]
    if donor is None:
        donor, _ = donor_ota.load_donor_pair()
    if len(tee1) != STOCK_REF["tee1_size"] or sha(current[:0x2000]) != STOCK_REF["boot0_brlyt_sha256"]:
        raise ValueError("installation requires the qualified stock preloader and TEE1")
    # Retain this unit's BRLYT/GPT and all bytes outside the signed GFH region.
    end = 0x8000 + struct.unpack_from("<I", donor, 0x8020)[0]
    if not 0x8300 < end <= len(donor) <= BLOCK:
        raise ValueError("invalid donor GFH length")
    if is_stock_bootchain(current, tee1, profile=prof):
        return current[:0x8000] + donor[0x8000:end] + current[end:]
    if (allow_patched
            and current[0x8000:end] == donor[0x8000:end]
            and sha(current[end:]) == prof["boot0_after_donor_sha256"]):
        return current[:0x8000] + donor[0x8000:end] + current[end:]
    raise ValueError("installation requires the qualified stock preloader and TEE1")


def extract_oem_code(current, tee1, *, allow_patched=False, profile=None):
    from firmware_profile import (
        extract_oem_code_from_boot0,
        extract_oem_code_from_patched_tee1,
        get_stock_profiles,
    )
    prof = profile if profile is not None else get_stock_profiles()[0]
    if sha(current[0x8000:]) == prof["boot0_tail_sha256"]:
        return extract_oem_code_from_boot0(current, expected_sha=prof["oem_code_sha256"])
    if allow_patched:
        return extract_oem_code_from_patched_tee1(tee1, expected_sha=prof["oem_code_sha256"])
    raise ValueError("installation requires the qualified stock preloader and TEE1")


def bootchain_status(current, is_stock, candidate):
    if is_stock:
        return "stock"
    if current == candidate:
        return "already-installed"
    raise ValueError("bootchain is neither qualified stock nor this unit's exact generated patch; refusing writes")


def apply_regions(plan, write, read, event, verify_final=lambda: None):
    """Restore every attempted region, including a partially failed write."""
    attempted = []
    try:
        for item in plan:
            attempted.append(item)
            event("write", region=item["name"])
            write(item, "new")
            if read(item) != item["new"]:
                raise RuntimeError("readback mismatch: " + item["name"])
            event("verified", region=item["name"])
        verify_final()
    except BaseException:
        errors = []
        for item in reversed(attempted):
            try:
                write(item, "old")
                if read(item) != item["old"]:
                    raise RuntimeError("rollback readback mismatch")
                event("rollback-verified", region=item["name"])
            except BaseException as error:
                errors.append(item["name"] + ": " + str(error))
        if errors:
            raise RuntimeError("ROLLBACK FAILED; keep RAM recovery powered: " + "; ".join(errors))
        raise


def install(args):
    import donor_ota
    from device_data import collect, load_device_data, DUMMY_MEID
    from firmware_profile import DEFAULT_DONOR_CACHE, REQUIRED_PARTITIONS, STOCK_REF
    from firmware_formats import mtd_partition
    from build_bootchain import write_candidate

    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    log = work / "events.jsonl"

    def event(kind, **values):
        line = json.dumps(dict(event=kind, **values))
        with log.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
        print(line, flush=True)

    def adb(*parts):
        return subprocess.run([args.adb, "-s", args.serial, *map(str, parts)],
                              check=True, capture_output=True, timeout=180).stdout

    def shell(*parts):
        return adb("shell", shlex.join(map(str, parts)))

    donor_preloader, donor_atf = donor_ota.load_donor_pair(
        donor_dir=getattr(args, "donor_dir", None),
        donor_ota=getattr(args, "donor_ota", None),
        download=bool(getattr(args, "download_donor", False)),
        cache_dir=DEFAULT_DONOR_CACHE,
    )

    metadata = json.loads((ROOT / "recovery-tools.json").read_text())
    if sha(adb("exec-out", "cat", BACKEND)) != metadata["crumpet-bootchain_sha256"]:
        raise ValueError("RAM recovery bootchain helper differs from this VM bundle")
    collect(work / "device-data", args.adb, args.serial)
    data = load_device_data(work / "device-data")
    data.update(meid=DUMMY_MEID, meid_source="explicit software dummy EchoMuseDummyID1")
    table = adb("shell", "cat /proc/mtd").decode()
    devices = {name: mtd_partition(table, name, size)
               for name, (_, size) in REQUIRED_PARTITIONS.items()}
    backups = {}
    for name in ("brhgptpl_0", "tee1", "tee2"):
        device, size = devices[name], REQUIRED_PARTITIONS[name][1]
        info = shell(BACKEND, "info", device).decode()
        if not all(re.search(r"\b" + key + "=" + str(value) + r"\b", info)
                   for key, value in (("size", size), ("erasesize", BLOCK), ("writesize", 4096))):
            raise ValueError("unexpected NAND geometry")
        image = adb("exec-out", "cat", device)
        if len(image) != size:
            raise ValueError("short NAND backup")
        (work / f"original-{name}.bin").write_bytes(image)
        backups[name] = image
    stock_profile, tee2_report = match_tee2_profile(backups["tee2"])
    ensure = bool(getattr(args, "ensure", False))
    stock = is_stock_bootchain(backups["brhgptpl_0"], backups["tee1"], profile=stock_profile)
    preloader = device_preloader(backups["brhgptpl_0"], backups["tee1"],
                                 donor=donor_preloader, allow_patched=ensure, profile=stock_profile)
    oem_code = extract_oem_code(backups["brhgptpl_0"], backups["tee1"],
                                allow_patched=ensure, profile=stock_profile)
    if getattr(args, "button_fastboot", False):
        from lk_bootargs import prepare
        if "preloader_atags" not in data:
            raise ValueError("original ATAG capture missing; start RAM recovery with the updated Fastboot bundle")
        fastboot_args = prepare(data["preloader_atags"])
        validate_boot_layout(backups["brhgptpl_0"], {"lk_a": (0x100000, 0x180000)})
        lk = adb("exec-out", "cat", mtd_partition(table, "lk_a", 0x180000))
        lk_body_size = STOCK_REF["lk_body_size"]
        if (len(lk) != 0x180000 or struct.unpack_from("<2I", lk) != (0x58881688, lk_body_size)
                or sha(lk[512:512 + lk_body_size]) != STOCK_REF["lk_body_sha256"]):
            raise ValueError("button Fastboot requires the qualified original LK")
        (work / "original-lk_a.bin").write_bytes(lk)
        manifest = write_candidate(
            work / "firmware", data, tee1=backups["tee1"], fastboot_args=fastboot_args,
            donor_preloader=donor_preloader, donor_atf=donor_atf, oem_code=oem_code,
            tee2_atf_size=stock_profile["tee2_atf_size"], tee2_tee_size=stock_profile["tee2_tee_size"],
        )
    else:
        manifest = write_candidate(
            work / "firmware", data, tee1=backups["tee1"],
            donor_preloader=donor_preloader, donor_atf=donor_atf, oem_code=oem_code,
            tee2_atf_size=stock_profile["tee2_atf_size"], tee2_tee_size=stock_profile["tee2_tee_size"],
        )
    new_tee1 = (work / "firmware/tee1_firmware_candidate.bin").read_bytes()
    state = bootchain_status((backups["brhgptpl_0"], backups["tee1"]),
                             stock, (preloader, new_tee1))
    if state == "already-installed":
        if adb("exec-out", "cat", devices["idme_nand"]) != data["idme"]:
            raise ValueError("device identity changed")
        (work / "install-plan.json").write_text(json.dumps(dict(
            device_serial=data["serial"], idme_sha256=sha(data["idme"]),
            bootchain_state=state, dummy_meid=True, firmware=manifest,
            **tee2_report,
            regions=[], ubi_writes=0, efuse_writes=0, boot_image_writes=0), indent=2) + "\n")
        event("already-installed", execute=args.execute, writes=0)
        return
    plan = []
    for name, block in [("tee1", n) for n in (11, 4, 3, 2, 1, 0)] + [("brhgptpl_0", 0)]:
        offset = block * BLOCK
        new = preloader if name == "brhgptpl_0" else new_tee1[offset:offset + BLOCK]
        item = dict(name=f"{name}-block{block}", device=devices[name],
                    offset=offset, new=new, old=backups[name][offset:offset + BLOCK])
        if len(new) != BLOCK:
            raise ValueError("wrong candidate block length")
        # Check every future erase block before the first write, not mid-install.
        shell(BACKEND, "check", item["device"], offset, BLOCK)
        for kind in ("new", "old"):
            (work / f'{item["name"]}-{kind}.bin').write_bytes(item[kind])
        plan.append(item)
    report = dict(device_serial=data["serial"], idme_sha256=sha(data["idme"]), bootchain_state=state,
                  dummy_meid=True, firmware=manifest,
                  **tee2_report,
                  regions=[{k: v for k, v in item.items() if k not in ("new", "old")} |
                           dict(new_sha256=sha(item["new"]), old_sha256=sha(item["old"])) for item in plan],
                  ubi_writes=0, efuse_writes=0, boot_image_writes=0)
    (work / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    event("plan-ready", path=str(work / "install-plan.json"), execute=args.execute)
    if not args.execute:
        return
    # Bind the freshly generated plan to the same physical unit and exact source
    # state immediately before erasing; reconnecting another unit must fail.
    if adb("exec-out", "cat", devices["idme_nand"]) != data["idme"]:
        raise ValueError("device identity changed")
    for name, original in backups.items():
        if adb("exec-out", "cat", devices[name]) != original:
            raise ValueError("source NAND changed while preparing plan")

    def write(item, kind):
        if adb("exec-out", "cat", devices["idme_nand"]) != data["idme"]:
            raise ValueError("physical device changed; refusing write/rollback on another unit")
        path = work / f'{item["name"]}-{kind}.bin'
        if path.read_bytes() != item[kind]:
            raise ValueError("local candidate/backup changed")
        remote = "/tmp/crumpet-bootchain-install.bin"
        adb("push", path, remote)
        if sha(adb("exec-out", "cat", remote)) != sha(item[kind]):
            raise ValueError("ADB upload changed")
        shell(BACKEND, "write", item["device"], item["offset"], remote)

    def read(item):
        remote = "/tmp/crumpet-bootchain-readback.bin"
        shell(BACKEND, "read", item["device"], item["offset"], BLOCK, remote)
        return adb("exec-out", "cat", remote)

    expected = bytearray(backups["tee1"])
    for item in plan:
        if item["device"] == devices["tee1"]:
            expected[item["offset"]:item["offset"] + BLOCK] = item["new"]

    def verify_final():
        if (adb("exec-out", "cat", devices["brhgptpl_0"]) != preloader
                or adb("exec-out", "cat", devices["tee1"]) != expected):
            raise RuntimeError("full partition readback mismatch")

    apply_regions(plan, write, read, event, verify_final)
    event("install-complete", reboot=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF", help="ADB transport serial")
    parser.add_argument("--work", required=True, type=Path, help="new private backup/output directory")
    parser.add_argument("--dummy-meid", action="store_true", help="explicit software dummy ID")
    parser.add_argument("--no-button-fastboot", dest="button_fastboot", action="store_false", default=True,
                        help="omit the action-button LK path (compatibility with old recovery captures)")
    parser.add_argument("--donor-dir", type=Path, help="directory containing verified NS6548 donor files")
    parser.add_argument("--donor-ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA .bin/.zip")
    parser.add_argument("--download-donor", action="store_true",
                        help="download required NS6548 donor byte ranges (~2.2 MiB) from Amazon's official OTA URL")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--ensure", action="store_true", help="accept the exact per-device patch as already installed")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()
    if not args.dummy_meid:
        parser.error("original MEID capture is unqualified; this installer requires --dummy-meid")
    if args.execute and not args.yes:
        parser.error("--execute requires --yes")
    install(args)


if __name__ == "__main__":
    main()
