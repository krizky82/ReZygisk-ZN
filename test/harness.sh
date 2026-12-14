#!/system/bin/sh
# Runs the combined installer in a throwaway mount namespace.
BB=/data/local/tmp/znntest/busybox
W=/data/local/tmp/znntest
# Guard: only ever run inside sandbox_exec (private tmpfs over /data/adb).
grep -q " /data/adb .* - tmpfs " /proc/self/mountinfo || { echo "harness: /data/adb is not a sandbox tmpfs; refusing" >&2; exit 1; }
if grep -q " /data/adb .* - tmpfs " /proc/1/mountinfo; then echo "harness: tmpfs visible to init; refusing" >&2; exit 1; fi
mkdir -p /data/adb/modules_update /data/adb/modules
export PATH=/data/local/tmp/znntest/bbin:$PATH
export ZIPFILE=$W/$1 TMPDIR=$W/tmp MODPATH=/data/adb/modules_update/$2
export BOOTMODE=true KSU=true KSU_KERNEL_VER_CODE=99999 KSU_VER_CODE=99999 API=36 ARCH=arm64 IS64BIT=true
rm -rf "$TMPDIR"; mkdir -p "$TMPDIR" "$MODPATH"
$BB unzip -o "$ZIPFILE" module.prop customize.sh -d "$TMPDIR" >/dev/null
exec $BB sh -c '
set -- "$1" "$2"
ui_print() { echo "$1"; }
abort() { ui_print "$1"; rm -rf "$MODPATH"; exit 1; }
grep_prop() { sed -n "s/^$1=//p" "${2:-/system/build.prop}" | head -n1; }
set_perm() { chown $2:$3 "$1"; chmod $4 "$1"; }
set_perm_recursive() { find "$1" -type d -exec chmod $4 {} +; find "$1" -type f -exec chmod $5 {} +; }
check_sepolicy() { return 0; }
. "$TMPDIR/customize.sh"
echo "== EXIT OK"
cd "$MODPATH" && find . \( -type f -o -type d \) | sort | while read f; do if [ -f "$f" ]; then echo "$(stat -c %a "$f") $(sha256sum "$f" | cut -c1-16) $f"; else echo "$(stat -c %a "$f") dir $f"; fi; done > '"$W/tree-\$2"'.txt
echo "== persisted: /data/adb listing"; find /data/adb -maxdepth 3 | sort
' sh "$1" "$2"
