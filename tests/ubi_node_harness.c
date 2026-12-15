#define _GNU_SOURCE
#define lstat test_lstat
#define mknod test_mknod
#define main crumpet_ubi_main
#include "../recovery/nand/crumpet-ubi.c"
#undef main
#undef lstat
#undef mknod

static int exists, mismatch;

int test_lstat(const char *path, struct stat *st) {
    (void)path;
    if (!exists) { errno = ENOENT; return -1; }
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFBLK | 0600;
    st->st_rdev = makedev(mismatch ? 251 : 250, 1);
    return 0;
}

int test_mknod(const char *path, mode_t mode, dev_t device) {
    (void)path; (void)mode; (void)device;
    exists = 1; /* ueventd creates the node after the initial lstat. */
    errno = EEXIST;
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    mismatch = !strcmp(argv[2], "mismatch");
    exists = mismatch;
    node(argv[1], "/fake/block-node", 1);
    puts("Concurrent creation accepted only for the expected device");
    return 0;
}
