#!/usr/bin/env bash
# Build all ARM static recovery helpers + standalone open-source adbd + mini-Linux initramfs.
# Runs on any Debian/Ubuntu x86_64 host or GitHub Actions runner in <60 seconds
# (replaces a ~100 GiB Android recovery build VM).
#
# Prerequisites on Ubuntu/Debian:
#   sudo apt-get install -y gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf \
#       libc6-dev-armhf-cross linux-libc-dev-armhf-cross git python3
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/build/recovery}"
CC="${ARM_CC:-arm-linux-gnueabihf-gcc}"
CXX="${ARM_CXX:-arm-linux-gnueabihf-g++}"
STRIP="${ARM_STRIP:-arm-linux-gnueabihf-strip}"

mkdir -p "$OUT_DIR/bin" "$OUT_DIR/obj"

echo "== [1/3] Compiling static ARM crumpet-mtd / crumpet-ubi helpers =="
MTD_CFLAGS="-static -O2 -Wall -Wextra -Werror"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-mtd"          "$REPO_ROOT/recovery/nand/crumpet-mtd.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-bootchain"    -DCRUMPET_BOOTCHAIN_TOOL "$REPO_ROOT/recovery/nand/crumpet-mtd.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-rollback-mtd" -DCRUMPET_ROLLBACK_TOOL  "$REPO_ROOT/recovery/nand/crumpet-mtd.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-ubi"          "$REPO_ROOT/recovery/nand/crumpet-ubi.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-rollback-ubi" -DCRUMPET_ROLLBACK_TOOL  "$REPO_ROOT/recovery/nand/crumpet-ubi.c"
"$STRIP" "$OUT_DIR"/bin/crumpet-* 2>/dev/null || true

echo "== [2/3] Building standalone open-source static ARM adbd (Apache-2.0, zero OpenSSL) =="
if [[ -n "${ADBD_BINARY:-}" && -f "$ADBD_BINARY" ]]; then
    cp "$ADBD_BINARY" "$OUT_DIR/bin/adbd"
else
    ADBD_SRC="$OUT_DIR/adbd-src"
    if [[ ! -d "$ADBD_SRC/.git" ]]; then
        git clone --depth 1 https://github.com/arduino/adbd.git "$ADBD_SRC"
    fi

    # Guard legacy gettid() for glibc >= 2.30 and replace unused <sys/capability.h> with <linux/capability.h>.
    python3 - "$ADBD_SRC" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
th = root / "include/cutils/threads.h"
txt = th.read_text(encoding="utf-8")
if "GLIBC_MINOR" not in txt:
    txt = txt.replace(
        "extern pid_t gettid();",
        "#if !defined(__GLIBC__) || (__GLIBC__ == 2 && __GLIBC_MINOR__ < 30)\nextern pid_t gettid();\n#endif",
    )
    th.write_text(txt, encoding="utf-8")
tc = root / "libcutils/threads.c"
txt = tc.read_text(encoding="utf-8")
if "GLIBC_MINOR" not in txt:
    txt = txt.replace(
        "#ifndef __ANDROID__",
        "#if !defined(__ANDROID__) && (!defined(__GLIBC__) || (__GLIBC__ == 2 && __GLIBC_MINOR__ < 30))",
    )
    tc.write_text(txt, encoding="utf-8")
ac = root / "adb/adb.cpp"
txt = ac.read_text(encoding="utf-8")
if "<sys/capability.h>" in txt:
    txt = txt.replace("#include <sys/capability.h>", "#include <linux/capability.h>")
    ac.write_text(txt, encoding="utf-8")
PY

    # Recovery runs exclusively over USB with ALLOW_ADBD_NO_AUTH=1 (ro.adb.secure=0),
    # so a minimal no-auth stub avoids linking OpenSSL into the static initramfs binary.
    cat > "$OUT_DIR/obj/adb_auth_noauth.cpp" <<'EOF'
#include "sysdeps.h"
#include "adb_auth.h"

void adbd_auth_init(void) {}
void adbd_cloexec_auth_socket() {}
int adb_auth_generate_token(void*, size_t) { return 0; }
int adb_auth_verify(uint8_t*, size_t, uint8_t*, int) { return 1; }
void adb_auth_confirm_key(unsigned char*, size_t, atransport* t) { adb_auth_verified(t); }
EOF

    ADBD_REV="$(git -C "$ADBD_SRC" rev-parse --short=12 HEAD 2>/dev/null || echo standalone)-mini"
    COMMON_FLAGS=(
        -O2
        -DADB_HOST=0
        -DADB_NON_ANDROID=1
        -DALLOW_ADBD_ROOT=1
        -DALLOW_ADBD_NO_AUTH=1
        -DANDROID_SMP=1
        -DHAVE_PTHREADS=1
        -D_GNU_SOURCE
        -D_FILE_OFFSET_BITS=64
        -DPROP_NAME_MAX=32
        -DPROP_VALUE_MAX=92
        "-DADB_REVISION=\"$ADBD_REV\""
        -Wno-unused-parameter
        -Wno-unused-function
        -Wno-deprecated-declarations
        -I"$ADBD_SRC/include"
        -I"$ADBD_SRC/base/include"
        -I"$ADBD_SRC/adb"
        -I"$ADBD_SRC/libcutils"
    )

    C_SRCS=(
        "$ADBD_SRC/libcutils/hashmap.c"
        "$ADBD_SRC/libcutils/native_handle.c"
        "$ADBD_SRC/libcutils/socket_inaddr_any_server_unix.c"
        "$ADBD_SRC/libcutils/socket_local_client_unix.c"
        "$ADBD_SRC/libcutils/socket_local_server_unix.c"
        "$ADBD_SRC/libcutils/socket_loopback_client_unix.c"
        "$ADBD_SRC/libcutils/socket_loopback_server_unix.c"
        "$ADBD_SRC/libcutils/socket_network_client_unix.c"
        "$ADBD_SRC/libcutils/config_utils.c"
        "$ADBD_SRC/libcutils/load_file.c"
        "$ADBD_SRC/libcutils/open_memstream.c"
        "$ADBD_SRC/libcutils/strdup16to8.c"
        "$ADBD_SRC/libcutils/strdup8to16.c"
        "$ADBD_SRC/libcutils/record_stream.c"
        "$ADBD_SRC/libcutils/process_name.c"
        "$ADBD_SRC/libcutils/properties_nonandroid.c"
        "$ADBD_SRC/libcutils/threads.c"
        "$ADBD_SRC/libcutils/sched_policy.c"
        "$ADBD_SRC/libcutils/iosched_policy.c"
    )

    CXX_SRCS=(
        "$ADBD_SRC/libcutils/sockets.cpp"
        "$ADBD_SRC/libcutils/sockets_unix.cpp"
        "$ADBD_SRC/base/errors_unix.cpp"
        "$ADBD_SRC/base/file.cpp"
        "$ADBD_SRC/base/logging.cpp"
        "$ADBD_SRC/base/parsenetaddress.cpp"
        "$ADBD_SRC/base/stringprintf.cpp"
        "$ADBD_SRC/base/strings.cpp"
        "$ADBD_SRC/adb/adb.cpp"
        "$ADBD_SRC/adb/adb_auth.cpp"
        "$ADBD_SRC/adb/adb_utils.cpp"
        "$ADBD_SRC/adb/adb_trace.cpp"
        "$ADBD_SRC/adb/adb_io.cpp"
        "$ADBD_SRC/adb/adb_listeners.cpp"
        "$ADBD_SRC/adb/diagnose_usb.cpp"
        "$ADBD_SRC/adb/shell_service.cpp"
        "$ADBD_SRC/adb/shell_service_protocol.cpp"
        "$ADBD_SRC/adb/sockets.cpp"
        "$ADBD_SRC/adb/transport.cpp"
        "$ADBD_SRC/adb/transport_local.cpp"
        "$ADBD_SRC/adb/transport_usb.cpp"
        "$ADBD_SRC/adb/log-non-android.cpp"
        "$ADBD_SRC/adb/fdevent.cpp"
        "$ADBD_SRC/adb/get_my_path_linux.cpp"
        "$ADBD_SRC/adb/services.cpp"
        "$ADBD_SRC/adb/file_sync_service.cpp"
        "$ADBD_SRC/adb/framebuffer_service.cpp"
        "$ADBD_SRC/adb/remount_service.cpp"
        "$ADBD_SRC/adb/set_verity_enable_state_service.cpp"
        "$ADBD_SRC/adb/usb_linux_client.cpp"
        "$ADBD_SRC/adb/daemon/main.cpp"
        "$OUT_DIR/obj/adb_auth_noauth.cpp"
    )

    OBJS=()
    for src in "${C_SRCS[@]}"; do
        obj="$OUT_DIR/obj/$(basename "$src").o"
        "$CC" "${COMMON_FLAGS[@]}" -c "$src" -o "$obj"
        OBJS+=("$obj")
    done
    for src in "${CXX_SRCS[@]}"; do
        obj="$OUT_DIR/obj/$(basename "$src" .cpp)_$(basename "$(dirname "$src")").o"
        "$CXX" -std=c++14 "${COMMON_FLAGS[@]}" -c "$src" -o "$obj"
        OBJS+=("$obj")
    done

    "$CXX" -static "${OBJS[@]}" -pthread -lresolv -lutil -o "$OUT_DIR/bin/adbd"
    "$STRIP" "$OUT_DIR/bin/adbd" 2>/dev/null || true
fi
chmod 0755 "$OUT_DIR"/bin/*

echo "== [3/3] Packing deterministic mini-Linux initramfs =="
python3 "$REPO_ROOT/recovery/build_initramfs.py" \
    --bin-dir "$OUT_DIR/bin" \
    --output "$OUT_DIR/crumpet-initramfs.cpio.gz" \
    --manifest "$OUT_DIR/initramfs-manifest.json"

echo "Built mini-Linux initramfs: $OUT_DIR/crumpet-initramfs.cpio.gz"
