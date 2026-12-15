/* Per-image adapter: the installed FireOS loader supplies its own FDT.
 * Enable our initramfs and suppress its FireOS-only dm/root arguments.
 * NAND, firmware authentication and all other FDT properties are untouched. */
typedef unsigned int u32;
static u32 be(const unsigned char *p) { return (u32)p[0]<<24 | (u32)p[1]<<16 | (u32)p[2]<<8 | p[3]; }
static int equal(const unsigned char *a, const char *b) {
    while (*b) if (*a++ != (unsigned char)*b++) return 0;
    return *a == 0;
}
static int prefix(const unsigned char *a, const char *b, u32 left) {
    while (*b) { if (!left-- || *a++ != (unsigned char)*b++) return 0; }
    return 1;
}
static void args(unsigned char *p, u32 n) {
    for (u32 i=0; i<n && p[i]; ++i) {
        if (i && p[i-1]!=' ') continue;
        u32 end=i;
        if (prefix(p+i,"skip_initramfs",n-i) && (i+14==n || !p[i+14] || p[i+14]==' ')) end=i+14;
        else if (prefix(p+i,"root=",n-i)) { while (end<n && p[end] && p[end]!=' ') ++end; }
        else if (prefix(p+i,"dm=\"",n-i)) {
            end=i+4;
            while (end<n && p[end] && p[end]!='"') ++end;
            if (end<n && p[end]=='"') ++end;
        }
        if (end>i) { while (i<end) p[i++]=' '; --i; }
    }
}
int patch_slot_cmdline(unsigned char *f) {
    if (be(f)!=0xd00dfeed) return 0;
    u32 total=be(f+4), so=be(f+8), st=be(f+12), size=be(f+36), ss=be(f+32);
    if (total<40 || total>0x1c000 || so>total || size>total-so || st>total || ss>total-st) return 0;
    u32 off=so, depth=0, chosen=0;
    while (off+4<=so+size) {
        u32 token=be(f+off); off+=4;
        if (token==1) {
            ++depth;
            if (depth==2 && so+size-off>=7) chosen=equal(f+off,"chosen");
            while (off<so+size && f[off]) ++off;
            if (off==so+size) return 0;
            off=(off+4)&~3U;
        } else if (token==2) {
            if (!depth) return 0;
            if (depth==2) chosen=0;
            --depth;
        } else if (token==3) {
            if (off+8>so+size) return 0;
            u32 n=be(f+off), name=be(f+off+4); off+=8;
            if (n>so+size-off || name>=ss) return 0;
            if (depth==2 && chosen && ss-name>=9 && equal(f+st+name,"bootargs")) {
                if (!n || n>4096 || f[off+n-1]) return 0;
                args(f+off,n);
                return 1;
            }
            off=(off+n+3)&~3U;
        } else if (token==9) return 0;
        else if (token!=4) return 0;
    }
    return 0;
}
