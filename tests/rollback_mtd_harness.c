/* Exercise the actual rolling-record implementation against a regular file. */
#define _GNU_SOURCE
#define CRUMPET_ROLLBACK_TOOL
#define ioctl test_ioctl
#define write test_write
#define main crumpet_tool_main
#include "../recovery/nand/crumpet-mtd.c"
#undef main
#undef ioctl
#undef write
#include <stdarg.h>

static int programmed_page[8];
extern ssize_t write(int fd, const void *buffer, size_t length);

ssize_t test_write(int fd, const void *buffer, size_t length) {
    off_t offset = lseek(fd, 0, SEEK_CUR);
    int block = (int)(offset / 262144), page = (int)((offset % 262144) / 4096);
    if (block < 0 || block >= 8 || page <= programmed_page[block]) {
        errno = EIO; return -1;
    }
    ssize_t result = write(fd, buffer, length);
    if (result > 0) programmed_page[block] = page + (int)((result - 1) / 4096);
    return result;
}

int test_ioctl(int fd, unsigned long request, ...) {
    va_list arguments;
    va_start(arguments, request);
    void *value = va_arg(arguments, void *);
    va_end(arguments);
    if (request == MEMGETINFO) {
        struct mtd_info_user *info = value;
        memset(info, 0, sizeof(*info));
        info->size = 2097152; info->erasesize = 262144; info->writesize = 4096;
        return 0;
    }
    if (request == MEMGETBADBLOCK) return 0;
    if (request == MEMERASE) {
        struct erase_info_user *range = value;
        programmed_page[range->start / 262144] = -1;
        unsigned char blank[4096];
        memset(blank, 255, sizeof(blank));
        for (uint32_t n = 0; n < range->length; n += sizeof(blank)) {
            if (pwrite(fd, blank, sizeof(blank), range->start + n) != sizeof(blank)) return -1;
        }
        return 0;
    }
    errno = EINVAL;
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned char *image = malloc(2097152), *before = malloc(262144), *record = malloc(262144);
    if (!image || !before || !record) return 3;
    const unsigned char flags[][2] = {{0x8e, 0x7f}, {0x4e, 0x7f}, {0x7f, 0x8e}, {0x8f, 0x8e}, {0x8f, 0x8e}};
    for (unsigned n = 0; n < sizeof(flags) / sizeof(flags[0]); ++n) {
        for (int i = 0; i < 8; ++i) programmed_page[i] = -1;
        memset(image, 255, 2097152);
        unsigned char *old_record = image + (n >= 3 ? (n == 3 ? 6 : 7) * 262144 : 0);
        memset(old_record, 0x5a, 262144);
        memcpy(old_record + 0x360, "\0ABB\1", 5);
        old_record[0x365] = flags[n][0]; old_record[0x366] = flags[n][1];
        memcpy(before, old_record, 262144);
        if (n >= 3) memcpy(image + 4096, old_record + 4096, 262144 - 4096);
        FILE *source = fopen(argv[1], "wb");
        if (!source || fwrite(image, 1, 2097152, source) != 2097152 || fclose(source)) return 4;
        const char *selected = (n == 2 || n == 4) ? "b" : "a";
        cmd_bcb(n == 4 ? "bcb-activate" : "bcb-select", argv[1], selected);
        int fd = open(argv[1], O_RDONLY), valid[8], spare;
        struct mtd_info_user info;
        get_info(fd, argv[1], &info);
        int chosen = rr_load(fd, &info, record, valid, &spare);
        if (n == 3 && chosen != 7) return 8;
        if (n == 4 && (chosen != 1 || record[0x366] != 0x7f)) return 9;
        close(fd);
        unsigned slot = (unsigned)(*selected - 'a');
        if ((record[0x365] & 0xf0) != (before[0x365] & 0xf0) ||
            (record[0x366] & 0xf0) != (n == 4 ? 0x70 : (before[0x366] & 0xf0))) return 5;
        if ((record[0x365 + slot] & 15) != 15 || (record[0x365 + 1 - slot] & 15) != 14) return 6;
        before[0x365] = record[0x365]; before[0x366] = record[0x366];
        if (memcmp(record, before, 262144)) return 7;
    }
    free(image); free(before); free(record);
    puts("Slot selection restored; both counters/success flags and other record data retained");
    return 0;
}
