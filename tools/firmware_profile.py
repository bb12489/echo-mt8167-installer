"""Fixed native NAND ABI for the signed donor; no OEM firmware binaries stored."""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ASSETS = ROOT / "assets/bootchain"
DEFAULT_DONOR_CACHE = ROOT / "donor-cache"
PROFILE = json.loads((ASSETS / "profile.json").read_text(encoding="utf-8"))
DERIVED = PROFILE["derived_hashes"]
STOCK_REF = PROFILE["stock_reference"]
STOCK_PROFILES = PROFILE.get("stock_profiles", [])
DONOR_OTA = PROFILE["donor_ota"]
RECOVERY_KERNEL_OTA = PROFILE["recovery_kernel_ota"]
DONOR_SHA = DONOR_OTA["preloader_sha256"]
DONOR_ATF_SHA = DONOR_OTA["atf_sha256"]

CONTEXT = 0x42000080
CTRL = 0x21500d
READ = 0x213b95
READ_COMMANDS = (0, 5, 0x30, 0x70, 0x90, 0xe0, 0xec, 0xee, 0xff)
# Physical ranges used by the donor/loader or installer; all other GPT
# partitions may vary, provided they do not overlap these ranges.
REQUIRED_PARTITIONS = {
    "brhgptpl_0": (0, 0x40000),
    "idme_nand": (0x600000, 0x200000),
    "misc": (0xa00000, 0x200000),
    "tee1": (0xe00000, 0x500000),
    "boot_a": (0x1300000, 0xf40000),
    "tee2": (0x2240000, 0x500000),
    "boot_b": (0x2740000, 0xf40000),
}
TEE1_BLOCKS = (0, 1, 2, 3, 4, 11)
BLOCK = 0x40000


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def asset(name):
    data = (ASSETS / name).read_bytes()
    if _sha(data) != PROFILE["hashes"][name]:
        raise ValueError("changed firmware asset: " + name)
    return data


def build_carrier_lk_header() -> bytes:
    """Build the 512-byte MTK LK carrier header appended after donor ATF in TEE1 block 0."""
    header = struct.pack(
        "<II32s10I",
        0x58881688,          # MTK magic
        0x00103580,          # span across blocks 0..4 up to 0x111f80
        b"lk",               # image name (32 bytes, NUL-padded)
        0xFFFFFFFF,          # load address
        0,                   # mode
        0x58891689,          # MTK extended header magic
        0x200,               # header size
        1,                   # header version
        0,                   # image type
        0,                   # image list end
        0x10,                # align size
        0,                   # dsize extend
        0,                   # maddr extend
    )
    return header + b"\xff" * (0x200 - len(header))


def build_tee1_block0(donor_atf: bytes) -> bytes:
    """Assemble TEE1 block 0 from the verified NS6548 donor ATF + carrier LK header."""
    if len(donor_atf) != DONOR_OTA["atf_size"] or _sha(donor_atf) != DONOR_ATF_SHA:
        raise ValueError("unexpected donor ATF input for TEE1 block 0")
    block = donor_atf + build_carrier_lk_header() + bytes(BLOCK - len(donor_atf) - 0x200)
    if _sha(block) != DERIVED["tee1_block0.bin"]:
        raise ValueError("constructed TEE1 block 0 hash mismatch")
    return block


def tee1_zero_block() -> bytes:
    block = bytes(BLOCK)
    if _sha(block) != DERIVED["tee1_zero_block"]:
        raise ValueError("zero block hash mismatch")
    return block


def build_block4_bootstrap(donor_preloader: bytes) -> bytes:
    """Reconstruct TEE1 block 4 bootstrap from self-authored patch + donor slices."""
    if len(donor_preloader) != DONOR_OTA["preloader_size"] or _sha(donor_preloader) != DONOR_SHA:
        raise ValueError("unexpected donor preloader input for block 4 bootstrap")
    patch = bytearray(asset("block4_bootstrap_patch.bin"))
    if len(patch) != 0x11F80 - 0xFA00:
        raise ValueError("unexpected block4_bootstrap_patch.bin length")
    # Re-splice the two small donor Thumb-2 routines stripped from the repository asset.
    patch[0x10700 - 0xFA00 : 0x10784 - 0xFA00] = donor_preloader[0x1E70C : 0x1E70C + 132]
    patch[0x10784 - 0xFA00 : 0x107D8 - 0xFA00] = donor_preloader[0x1CEC0 : 0x1CEC0 + 84]
    block = bytes(0xFA00) + bytes(patch) + b"\xff" * (BLOCK - 0x11F80)
    if _sha(block) != DERIVED["block4_bootstrap.bin"]:
        raise ValueError("constructed block 4 bootstrap hash mismatch")
    return block


def get_stock_profiles() -> list[dict]:
    """Return all qualified Crumpet stock firmware profiles.

    The primary profile always reflects live STOCK_REF / DERIVED entries (so tests
    that patch STOCK_REF/DERIVED continue to exercise the default profile cleanly),
    followed by any additional pinned eras (e.g. NS6566-NS6570 and NS6561 0xE600 ATF).
    """
    primary = {
        "name": "ns6571",
        "boot0_tail_sha256": STOCK_REF["boot0_tail_sha256"],
        "boot0_after_donor_sha256": STOCK_REF["boot0_after_donor_sha256"],
        "oem_code_sha256": DERIVED["oem_code.bin"],
        "tee1_blocks_sha256": STOCK_REF["tee1_blocks_sha256"],
        "tee2_atf_offset": STOCK_REF["tee2_atf_offset"],
        "tee2_atf_size": STOCK_REF["tee2_atf_size"],
        "tee2_atf_sha256": STOCK_REF["tee2_atf_sha256"],
        "tee2_tee_offset": STOCK_REF["tee2_tee_offset"],
        "tee2_tee_size": STOCK_REF["tee2_tee_size"],
        "tee2_tee_sha256": STOCK_REF["tee2_tee_sha256"],
    }
    extras = [p for p in STOCK_PROFILES if p.get("name") != "ns6571"]
    return [primary] + extras


def select_firmware_bridge(atf_size: int = 0xD600) -> bytes:
    """Return the verified firmware bridge for the matched TEE2 ATF container size.

    0xD600 (NS6571+) uses the untouched repository asset byte-for-byte.
    0xE600 (NS6561-NS6570) updates only the three ATF-layout ARM instructions:
      - 0x02C4: mov r2, #0xd600 -> mov r2, #0xe600 (ATF copy length)
      - 0x02D4: add r1, r6, #0xd800 -> add r1, r6, #0xe800 (TEE source offset 0x40C43A00)
      - 0x0500: bne #0x40c003e8 -> nop (skip 0xD600-specific 0x4300e110 BSS check;
                ATF is freshly decrypted from TEE2 on cold boot and UART0 is initialized)
    """
    raw = asset("firmware_bridge.bin")
    if atf_size == 0xD600:
        return raw
    if atf_size != 0xE600:
        raise ValueError(f"unsupported ATF container size for firmware bridge: {atf_size:#x}")
    bridge = bytearray(raw)
    patches = (
        (0x02C4, 0xE3A02CD6, 0xE3A02CE6),
        (0x02D4, 0xE2861B36, 0xE2861B3A),
        (0x0500, 0x1AFFFFB8, 0xE320F000),
    )
    for offset, old_word, new_word in patches:
        actual = struct.unpack_from("<I", bridge, offset)[0]
        if actual != old_word:
            raise ValueError(f"unexpected firmware_bridge instruction at {offset:#x}: {actual:#x}")
        struct.pack_into("<I", bridge, offset, new_word)
    return bytes(bridge)


def extract_oem_code_from_boot0(boot0: bytes, expected_sha: str | None = None) -> bytes:
    offset = STOCK_REF["oem_code_offset"]
    size = STOCK_REF["oem_code_size"]
    if len(boot0) < offset + size:
        raise ValueError("Boot0 too short to contain OEM preloader code")
    oem = boot0[offset:offset + size]
    target_sha = expected_sha if expected_sha is not None else DERIVED["oem_code.bin"]
    if _sha(oem) != target_sha:
        raise ValueError("Boot0 OEM preloader code hash mismatch")
    return oem


def extract_oem_code_from_patched_tee1(tee1: bytes, expected_sha: str | None = None) -> bytes:
    offset = 0x2C0000 + 0x16000  # block 11 + FIRMWARE_OEM_OFFSET
    size = STOCK_REF["oem_code_size"]
    if len(tee1) < offset + size:
        raise ValueError("TEE1 too short to contain embedded OEM code")
    oem = tee1[offset:offset + size]
    target_sha = expected_sha if expected_sha is not None else DERIVED["oem_code.bin"]
    if _sha(oem) != target_sha:
        raise ValueError("TEE1 embedded OEM code hash mismatch")
    return oem


def load_stock_pvt_dtb(sources=None) -> bytes:
    """Extract the verified Crumpet PVT DTB from the bundle kernel or repo zImage-dtb."""
    import firmware_dtb

    candidates = list(sources) if sources is not None else [
        ROOT / "crumpet-recovery.bin",
        DEFAULT_DONOR_CACHE / "zImage-dtb",
    ]
    for path in candidates:
        path = Path(path)
        if not path.is_file():
            continue
        try:
            dtb = firmware_dtb.select_dtb(path.read_bytes())
        except AssertionError:
            continue
        if _sha(dtb) == DERIVED["stock_pvt.dtb"]:
            return dtb
    raise FileNotFoundError(
        "Could not locate verified stock Crumpet PVT DTB in crumpet-recovery.bin or donor-cache/zImage-dtb. "
        "Run 'python tools/donor_ota.py --download --with-kernel' first."
    )


def assemble_arm(base, instructions, literals):
    words = list(instructions)
    pool = base + 4 * len(words)
    for index, value in enumerate(words):
        if isinstance(value, tuple):
            if len(value) == 3:
                _, condition, target = value
                words[index] = condition << 28 | 0x0a000000 | ((target - index - 2) & 0xffffff)
            else:
                register, literal = value
                offset = pool + 4 * literal - (base + 4 * index + 8)
                if not 0 <= offset < 4096:
                    raise ValueError("ARM literal is out of range")
                words[index] = 0xe59f0000 | register << 12 | offset
    return struct.pack('<%dI' % len(words), *words) + struct.pack('<%dI' % len(literals), *literals)
