"""Pure-Python SELinux binary policydb patcher for Crumpet Root-ADB.

Applies the exact two policy additions required by the RAM-only Root-ADB overlay
while keeping global SELinux Enforcing and preserving all other rules verbatim:
  1. allow init su:process transition;
  2. genfscon ramfs / <rootfs "/" context>;

Requires `su` to already be permissive in the input policy (fails closed
otherwise). Supports SELinux binary policydb versions 26-33 (Android / Fire OS
uses v30).
"""
from __future__ import annotations

import struct
from typing import Dict, List, Tuple

SELINUX_MAGIC = 0xF97CFF8C
POLICYDB_CONFIG_MLS = 0x1
AVTAB_ALLOWED = 0x0001
AVTAB_XPERMS = 0x0700
CEXPR_NAMES = 5


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def u8(self) -> int:
        val = self.data[self.pos]
        self.pos += 1
        return val

    def u16(self) -> int:
        (val,) = struct.unpack_from("<H", self.data, self.pos)
        self.pos += 2
        return val

    def u32(self) -> int:
        (val,) = struct.unpack_from("<I", self.data, self.pos)
        self.pos += 4
        return val

    def u64(self) -> int:
        (val,) = struct.unpack_from("<Q", self.data, self.pos)
        self.pos += 8
        return val

    def read(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.data):
            raise ValueError("unexpected EOF in sepolicy")
        out = self.data[self.pos:end]
        self.pos = end
        return out

    def read_str(self, n: int) -> str:
        return self.read(n).decode("ascii")

    def read_ebitmap(self) -> set[int]:
        mapsize = self.u32()
        highbit = self.u32()
        count = self.u32()
        if mapsize != 64:
            raise ValueError(f"unsupported ebitmap mapsize {mapsize}")
        bits: set[int] = set()
        for _ in range(count):
            startbit = self.u32()
            word = self.u64()
            if startbit >= highbit:
                raise ValueError("invalid ebitmap startbit")
            for bit in range(64):
                if word & (1 << bit):
                    bits.add(startbit + bit)
        return bits

    def skip_mls_level(self) -> None:
        self.u32()  # sens
        self.read_ebitmap()  # cat

    def skip_mls_range(self) -> None:
        items = self.u32()
        if items not in (1, 2):
            raise ValueError(f"invalid MLS range item count {items}")
        self.u32()  # low sens
        if items > 1:
            self.u32()  # high sens
        self.read_ebitmap()  # low cat
        if items > 1:
            self.read_ebitmap()  # high cat

    def read_context_bytes(self, mls: bool) -> bytes:
        start = self.pos
        self.u32()  # user
        self.u32()  # role
        self.u32()  # type
        if mls:
            self.skip_mls_range()
        return self.data[start:self.pos]

    def skip_constraint_exprs(self, vers: int) -> None:
        nexpr = self.u32()
        for _ in range(nexpr):
            expr_type = self.u32()
            self.u32()  # attr
            self.u32()  # op
            if expr_type == CEXPR_NAMES:
                self.read_ebitmap()  # names
                if vers >= 25:
                    self.read_ebitmap()  # type_names.types
                    self.read_ebitmap()  # type_names.negset
                    self.u32()  # type_names.flags

    def skip_avtab_entry(self, vers: int) -> Tuple[int, int, int, int, int]:
        """Read one avtab entry; returns (src, tgt, cls, spec, data_offset)."""
        src = self.u16()
        tgt = self.u16()
        cls = self.u16()
        spec = self.u16()
        data_offset = self.pos
        if vers >= 30 and (spec & AVTAB_XPERMS):
            self.read(2 + 32)
        else:
            self.u32()
        return src, tgt, cls, spec, data_offset


def patch_sepolicy(raw: bytes) -> bytes:
    """Return patched SELinux binary policy with init->su transition and ramfs genfscon."""
    r = _Reader(raw)
    magic = r.u32()
    if magic != SELINUX_MAGIC:
        raise ValueError(f"invalid sepolicy magic: 0x{magic:08x}")
    str_len = r.u32()
    pstr = r.read_str(str_len)
    if pstr != "SE Linux":
        raise ValueError(f"unexpected sepolicy string: {pstr!r}")
    vers = r.u32()
    if not (26 <= vers <= 33):
        raise ValueError(f"unsupported sepolicy version: {vers}")
    config = r.u32()
    mls = bool(config & POLICYDB_CONFIG_MLS)
    symtab_n = r.u32()
    ocon_n = r.u32()
    if symtab_n != 8 or ocon_n < 7:
        raise ValueError(f"unexpected sepolicy table counts: symtab={symtab_n}, ocon={ocon_n}")

    r.read_ebitmap()  # policycaps
    permissive_map = r.read_ebitmap()

    # 0: commons
    commons: Dict[str, Dict[str, int]] = {}
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        _val = r.u32()
        _p_nprim = r.u32()
        p_nel = r.u32()
        cname = r.read_str(klen)
        perms: Dict[str, int] = {}
        for _ in range(p_nel):
            plen = r.u32()
            pval = r.u32()
            pname = r.read_str(plen)
            perms[pname] = pval
        commons[cname] = perms

    # 1: classes
    classes: Dict[str, Tuple[int, Dict[str, int]]] = {}
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        cklen = r.u32()
        val = r.u32()
        _p_nprim = r.u32()
        p_nel = r.u32()
        ncons = r.u32()
        cname = r.read_str(klen)
        comkey = r.read_str(cklen) if cklen else ""
        perms = dict(commons.get(comkey, {}))
        for _ in range(p_nel):
            plen = r.u32()
            pval = r.u32()
            pname = r.read_str(plen)
            perms[pname] = pval
        for _ in range(ncons):
            r.u32()  # perms mask
            r.skip_constraint_exprs(vers)
        nvalid = r.u32()
        for _ in range(nvalid):
            r.skip_constraint_exprs(vers)
        if vers >= 27:
            r.u32()  # default_user
            r.u32()  # default_role
            r.u32()  # default_range
        if vers >= 28:
            r.u32()  # default_type
        classes[cname] = (val, perms)

    # 2: roles
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        r.u32()  # value
        r.u32()  # bounds
        r.read(klen)
        r.read_ebitmap()  # dominates
        r.read_ebitmap()  # types

    # 3: types
    types: Dict[str, int] = {}
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        val = r.u32()
        r.u32()  # properties
        r.u32()  # bounds
        tname = r.read_str(klen)
        types[tname] = val

    # 4: users
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        r.u32()  # value
        r.u32()  # bounds
        r.read(klen)
        r.read_ebitmap()  # roles
        if mls:
            r.skip_mls_range()
            r.skip_mls_level()

    # 5: bools
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        r.u32()  # value
        r.u32()  # state
        klen = r.u32()
        r.read(klen)

    # 6: levels
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        r.u32()  # isalias
        r.read(klen)
        r.skip_mls_level()

    # 7: cats
    _nprim, nel = r.u32(), r.u32()
    for _ in range(nel):
        klen = r.u32()
        r.u32()  # value
        r.u32()  # isalias
        r.read(klen)

    if "init" not in types or "su" not in types or "process" not in classes:
        raise ValueError("sepolicy is missing required init/su/process definitions")
    init_val = types["init"]
    su_val = types["su"]
    process_val, process_perms = classes["process"]
    if "transition" not in process_perms:
        raise ValueError("sepolicy process class is missing transition permission")
    trans_val = process_perms["transition"]
    if not (1 <= trans_val <= 32):
        raise ValueError(f"unexpected transition permission value: {trans_val}")
    if su_val not in permissive_map:
        raise ValueError("sepolicy su domain is not permissive; refusing to patch")
    trans_bit = 1 << (trans_val - 1)

    # te_avtab
    avtab_count_off = r.pos
    avtab_nel = r.u32()
    avtab_hit_off = None
    for _ in range(avtab_nel):
        src, tgt, cls, spec, data_off = r.skip_avtab_entry(vers)
        if src == init_val and tgt == su_val and cls == process_val and spec == AVTAB_ALLOWED:
            avtab_hit_off = data_off
    avtab_end_off = r.pos

    # cond_list
    cond_len = r.u32()
    for _ in range(cond_len):
        r.u32()  # cur_state
        expr_len = r.u32()
        for _ in range(expr_len):
            r.u32()  # expr_type
            r.u32()  # bool
        for _side in range(2):
            list_len = r.u32()
            for _ in range(list_len):
                r.skip_avtab_entry(vers)

    # role_trans
    rt_nel = r.u32()
    for _ in range(rt_nel):
        r.u32()
        r.u32()
        r.u32()
        if vers >= 26:
            r.u32()

    # role_allow
    ra_nel = r.u32()
    for _ in range(ra_nel):
        r.u32()
        r.u32()

    # filename_trans
    ft_nel = r.u32()
    for _ in range(ft_nel):
        nlen = r.u32()
        r.read(nlen)
        r.u32()
        r.u32()
        r.u32()
        r.u32()

    # ocontexts (7 tables)
    for table_idx in range(ocon_n):
        nel = r.u32()
        for _ in range(nel):
            if table_idx == 0:  # ISID
                r.u32()
                r.read_context_bytes(mls)
            elif table_idx == 1:  # FS
                nlen = r.u32()
                r.read(nlen)
                r.read_context_bytes(mls)
                r.read_context_bytes(mls)
            elif table_idx == 2:  # PORT
                r.u32(); r.u32(); r.u32()
                r.read_context_bytes(mls)
            elif table_idx == 3:  # NETIF
                nlen = r.u32()
                r.read(nlen)
                r.read_context_bytes(mls)
                r.read_context_bytes(mls)
            elif table_idx == 4:  # NODE
                r.u32(); r.u32()
                r.read_context_bytes(mls)
            elif table_idx == 5:  # FSUSE
                r.u32()
                nlen = r.u32()
                r.read(nlen)
                r.read_context_bytes(mls)
            elif table_idx == 6:  # NODE6
                r.read(32)
                r.read_context_bytes(mls)
            else:
                raise ValueError(f"unsupported ocontext table {table_idx}")

    # genfs
    genfs_count_off = r.pos
    genfs_nel = r.u32()
    root_context_bytes = None
    ramfs_insert_off = None
    ramfs_exists = False
    for _ in range(genfs_nel):
        entry_start = r.pos
        flen = r.u32()
        fstype = r.read_str(flen)
        if fstype == "ramfs":
            ramfs_exists = True
        if ramfs_insert_off is None and fstype > "ramfs":
            ramfs_insert_off = entry_start
        oc_nel = r.u32()
        for _ in range(oc_nel):
            plen = r.u32()
            path = r.read_str(plen)
            sclass = r.u32()
            ctx = r.read_context_bytes(mls)
            if fstype == "rootfs" and path == "/" and sclass == 0:
                root_context_bytes = ctx
    if ramfs_insert_off is None:
        ramfs_insert_off = r.pos

    if root_context_bytes is None:
        raise ValueError("sepolicy is missing genfscon rootfs /")
    if ramfs_exists:
        raise ValueError("sepolicy already defines genfscon ramfs")

    # Apply edits from back to front so earlier offsets remain valid.
    out = bytearray(raw)
    ramfs_record = (
        struct.pack("<I", 5) + b"ramfs"
        + struct.pack("<I", 1)
        + struct.pack("<I", 1) + b"/" + struct.pack("<I", 0)
        + root_context_bytes
    )
    out[ramfs_insert_off:ramfs_insert_off] = ramfs_record
    struct.pack_into("<I", out, genfs_count_off, genfs_nel + 1)

    if avtab_hit_off is not None:
        (existing,) = struct.unpack_from("<I", out, avtab_hit_off)
        struct.pack_into("<I", out, avtab_hit_off, existing | trans_bit)
    else:
        entry = struct.pack("<HHHHI", init_val, su_val, process_val, AVTAB_ALLOWED, trans_bit)
        out[avtab_end_off:avtab_end_off] = entry
        struct.pack_into("<I", out, avtab_count_off, avtab_nel + 1)

    return bytes(out)


if __name__ == "__main__":
    import pathlib, sys
    if len(sys.argv) != 3:
        raise SystemExit("usage: sepolicy_patch.py <input> <output>")
    src = pathlib.Path(sys.argv[1]).read_bytes()
    pathlib.Path(sys.argv[2]).write_bytes(patch_sepolicy(src))
