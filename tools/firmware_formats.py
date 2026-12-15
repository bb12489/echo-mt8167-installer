"""Factory IDME and FDT helpers; no factory identity is stored in this module."""
import re
import struct
from build_crumpet_fastboot import be32, fdt_properties


def mtd_partition(table, name, size):
    """Resolve only a needed MTD name; unrelated entries and indices may vary."""
    matches = re.findall(r'^mtd([0-9]+): ([0-9a-fA-F]+) ([0-9a-fA-F]+) "'
                         + re.escape(name) + r'"\s*$', table, re.MULTILINE)
    if (len(matches) != 1 or int(matches[0][1], 16) != size
            or int(matches[0][2], 16) != 0x40000):
        raise ValueError("unexpected MTD mapping/geometry: " + name)
    return "/dev/mtd/mtd" + str(int(matches[0][0]))


def _parse_idme_block(data):
    """Decode a single factory v2.1 IDME erase block; values stay in memory."""
    if len(data) < 16 or data[:12] != b"beefdeed2.1\0":
        raise ValueError("Unknown or truncated IDME container")
    count, = struct.unpack_from("<I", data, 12)
    if not 1 <= count <= 256:
        raise ValueError("IDME record count outside bound")
    cursor, records = 16, {}
    for _ in range(count):
        if cursor + 28 > len(data):
            raise ValueError("Truncated IDME record")
        name = data[cursor:cursor + 16].split(b"\0")[0].decode("ascii")
        length, exported, permissions = struct.unpack_from("<III", data, cursor + 16)
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,16}", name) or name in records or
                length > 65536 or cursor + 28 + length > len(data) or
                exported not in (0, 1) or permissions & ~0o777):
            raise ValueError("Invalid IDME record name, bounds or attributes")
        records[name] = {"offset": cursor, "bytes": length, "exported": exported,
                         "permissions": permissions, "value": data[cursor + 28:cursor + 28 + length]}
        cursor = (cursor + 28 + length + 3) & ~3
    return records


def idme_records(data):
    """Decode the saved factory v2.1 record layout from either a single block or full idme_nand.

    On MT8167 raw NAND, idme_nand (0x200000 bytes, 8 x 0x40000 erase blocks) wear-levels
    the active beefdeed2.1 container across erase blocks (e.g. block 0 at 0x0, block 4 at
    0x100000, or block 6 at 0x180000) while inactive blocks stay erased (0xFF).
    """
    if len(data) == 0x200000:
        found = []
        for offset in range(0, len(data), 0x40000):
            block = data[offset:offset + 0x40000]
            if block[:12] == b"beefdeed2.1\0":
                found.append(_parse_idme_block(block))
        if not found:
            raise ValueError("Unknown or truncated IDME container")
        first = found[0]
        if any(rec != first for rec in found[1:]):
            raise ValueError("Ambiguous IDME partition: multiple distinct v2.1 containers")
        return first
    return _parse_idme_block(data)


def serialize_fdt(template, nodes):
    """Serialize parsed v17 nodes, preserving reservations and child order."""
    names, body = bytearray(), bytearray()
    offsets = {}

    def word(value):
        return struct.pack(">I", value)

    def emit(path):
        name = b"" if path == "/" else path.rsplit("/", 1)[1].encode("ascii")
        body.extend(word(1) + (name + b"\0").ljust((len(name) + 4) & ~3, b"\0"))
        for key, value in nodes[path].items():
            if key not in offsets:
                offsets[key] = len(names)
                names.extend(key.encode("ascii") + b"\0")
            body.extend(struct.pack(">III", 3, len(value), offsets[key]))
            body.extend(value + bytes((-len(value)) % 4))
        for child in nodes:
            if child != "/" and (child.rsplit("/", 1)[0] or "/") == path:
                emit(child)
        body.extend(word(2))

    emit("/")
    body.extend(word(9))
    header = bytearray(template[:be32(template, 8)])
    struct.pack_into(">I", header, 4, len(header) + len(body) + len(names))
    struct.pack_into(">I", header, 12, len(header) + len(body))
    struct.pack_into(">II", header, 32, len(names), len(body))
    result = bytes(header + body + names)
    if fdt_properties(result) != nodes:
        raise ValueError("FDT serialization changed properties")
    return result
