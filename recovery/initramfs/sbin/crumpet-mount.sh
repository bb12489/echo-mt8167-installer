#!/sbin/sh
# Clean mount/unmount helper for NAND UBI/UBIFS and SquashFS targets.
# Plain Linux mount/umount helper for recovery scripts.
set -eu
PATH=/sbin:/bin:/system/bin:$PATH

[ "$#" -eq 2 ] || { echo "Usage: crumpet-mount.sh mount|unmount /data|/cache|/persist|/system" >&2; exit 2; }
action="$1"
target="$2"

case "$action" in
    unmount)
        sync
        if grep -q " ${target} " /proc/mounts 2>/dev/null; then
            umount "$target"
        fi
        exit 0
        ;;
    mount)
        mkdir -p "$target"
        if grep -q " ${target} " /proc/mounts 2>/dev/null; then
            exit 0
        fi
        case "$target" in
            /data)
                dev=$(readlink -f /dev/crumpet/ubi/userdata)
                mount -t ubifs "$dev" /data
                ;;
            /cache)
                dev=$(readlink -f /dev/crumpet/ubi/cache)
                mount -t ubifs "$dev" /cache
                ;;
            /persist)
                dev=$(readlink -f /dev/crumpet/ubi/persist)
                mount -t ubifs "$dev" /persist
                ;;
            /system)
                dev=$(readlink -f /dev/block/current-system)
                mount -t squashfs -o ro "$dev" /system
                ;;
            *)
                echo "Unsupported mount target: $target" >&2
                exit 2
                ;;
        esac
        ;;
    *)
        echo "Unsupported action: $action" >&2
        exit 2
        ;;
esac
