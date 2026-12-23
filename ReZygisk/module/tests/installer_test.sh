#!/usr/bin/env bash
# Characterization tests for the installer scripts (host-runnable, no device).
#   RULE-026  module/src/customize.sh  environment gates (aborts before any extraction)
#   RULE-027  module/src/verify.sh     per-file sha256 verification (extract())
#
# The real scripts are the oracle: customize.sh is cut right before "Extracting verify.sh"
# (so only the gates run) after its @MIN_*@ placeholders are filled with the values below;
# verify.sh is sourced unmodified. Root-manager helpers are stubbed.
#
# usage: bash module/tests/installer_test.sh        (from ReZygisk/)
# Temp files go under $ZN_TEST_TMP (default: $TMPDIR or /data/data/com.termux/files/usr/tmp).
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/../src"
[ -f "$SRC/customize.sh" ] && [ -f "$SRC/verify.sh" ] || { echo "FATAL: installer sources not found in $SRC"; exit 2; }

BASE=${ZN_TEST_TMP:-${TMPDIR:-/data/data/com.termux/files/usr/tmp}}
WORK=$(mktemp -d "$BASE/zn-installer-test.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0; CASES=0
ok()   { PASS=$((PASS+1)); }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }
check() { # check <name> <expected> <actual>
  CASES=$((CASES+1))
  if [ "$2" = "$3" ]; then ok; else bad "$1: expected [$2] got [$3]"; fi
}
contains() { # contains <name> <needle> <haystack>
  CASES=$((CASES+1))
  case "$3" in *"$2"*) ok;; *) bad "$1: [$2] not in output";; esac
}

# ---------------------------------------------------------------- RULE-026
# Thresholds are fake build-time values chosen to be distinct (the shipped values are
# filled in by the Makefile: see common.mk). KSU 10940, ksud 11425, Magisk 26402, APatch 10655.
GATES="$WORK/gates.sh"
sed -e 's/@DEBUG@/false/' -e 's/@MIN_KSU_VERSION@/10940/' -e 's/@MIN_KSUD_VERSION@/11425/' \
    -e 's/@MIN_MAGISK_VERSION@/26402/' -e 's/@MIN_APATCH_VERSION@/10655/' \
    -e '/ui_print "- Extracting verify.sh"/,$d' "$SRC/customize.sh" > "$GATES"
echo 'echo GATES_PASSED' >> "$GATES"
grep -q 'GATES_PASSED' "$GATES" && ! grep -q 'Extracting verify.sh' "$GATES" || { echo "FATAL: cannot cut customize.sh"; exit 2; }

mkdir -p "$WORK/fakebin-magisk"; printf '#!/bin/sh\n' > "$WORK/fakebin-magisk/magisk"; chmod +x "$WORK/fakebin-magisk/magisk"
mkdir -p "$WORK/tmpdir"; printf 'version=v1.0.0\n' > "$WORK/tmpdir/module.prop"

# run_gates VAR=VAL ... ; prints "<exit>|<output>"
run_gates() {
  local out rc
  out=$(env -i PATH="$PATH_FOR_GATES" HOME="$WORK" TMPDIR="$WORK/tmpdir" API=30 ARCH=arm64 "$@" \
        bash -c 'ui_print() { echo "$*"; }; abort() { echo "ABORT: $*"; exit 99; }
                 grep_prop() { sed -n "s/^$1=//p" "$2" | head -n1; }; . "$0"' "$GATES" 2>&1)
  rc=$?
  echo "$rc|$out"
}
if [ -d /data/data/com.termux/files/usr/bin ]; then
  BASEPATH="/data/data/com.termux/files/usr/bin"
else
  BASEPATH="${PATH:-/usr/bin:/bin}"
fi
PATH_FOR_GATES="$BASEPATH"

r=$(run_gates BOOTMODE=true KSU=true KSU_KERNEL_VER_CODE=10940 KSU_VER_CODE=11425);   check "026 ksu at minimum passes" "0" "${r%%|*}"
contains "026 ksu at minimum passes" "GATES_PASSED" "$r"
r=$(run_gates BOOTMODE=true KSU=true KSU_KERNEL_VER_CODE=10939 KSU_VER_CODE=11425);   check "026 ksu kernel 10939 aborts" "99" "${r%%|*}"
contains "026 ksu kernel too old msg" "KernelSU version is too old" "$r"
r=$(run_gates BOOTMODE=true KSU=true KSU_KERNEL_VER_CODE=10940 KSU_VER_CODE=11424);   check "026 ksud 11424 aborts" "99" "${r%%|*}"
contains "026 ksud too old msg" "ksud version is too old" "$r"
r=$(run_gates BOOTMODE=true KSU=true KSU_VER_CODE=11425);                             check "026 ksu kernel version unset aborts" "99" "${r%%|*}"
r=$(run_gates BOOTMODE=true KSU=true KSU_KERNEL_VER_CODE=10940);                      check "026 ksud version unset aborts" "99" "${r%%|*}"
PATH_FOR_GATES="$WORK/fakebin-magisk:$BASEPATH"
r=$(run_gates BOOTMODE=true KSU=true KSU_KERNEL_VER_CODE=10940 KSU_VER_CODE=11425);   check "026 ksu with magisk on PATH aborts" "99" "${r%%|*}"
contains "026 multiple root msg" "Multiple root implementation is NOT supported" "$r"
# Pins the inherited asymmetry: only the KernelSU branch checks for a second root implementation.
r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402);                                   check "026 magisk branch does not check PATH for magisk" "0" "${r%%|*}"
PATH_FOR_GATES="$BASEPATH"

r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402);                                   check "026 magisk 26402 passes" "0" "${r%%|*}"
r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26401);                                   check "026 magisk 26401 aborts" "99" "${r%%|*}"
contains "026 magisk too old msg" "Magisk version is too old" "$r"
r=$(run_gates BOOTMODE=true APATCH=true APATCH_VER_CODE=10655);                       check "026 apatch 10655 passes" "0" "${r%%|*}"
r=$(run_gates BOOTMODE=true APATCH=true APATCH_VER_CODE=10654);                       check "026 apatch 10654 aborts" "99" "${r%%|*}"
contains "026 apatch too old msg" "APatch version is too old" "$r"
r=$(run_gates BOOTMODE=true APATCH=true);                                             check "026 apatch version unset aborts" "99" "${r%%|*}"

r=$(run_gates KSU=true KSU_KERNEL_VER_CODE=10940 KSU_VER_CODE=11425);                 check "026 recovery (no BOOTMODE) aborts" "99" "${r%%|*}"
contains "026 recovery msg" "Install from recovery is not supported" "$r"
r=$(run_gates BOOTMODE=true);                                                         check "026 unknown manager aborts" "99" "${r%%|*}"
contains "026 unknown manager msg" "Install from recovery is not supported" "$r"

r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402 API=25);                            check "026 sdk 25 passes" "0" "${r%%|*}"
r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402 API=24);                            check "026 sdk 24 aborts" "99" "${r%%|*}"
contains "026 sdk msg" "Minimal supported sdk is 25" "$r"
for a in arm arm64 x86 x64; do
  r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402 ARCH=$a);                         check "026 arch $a passes" "0" "${r%%|*}"
done
r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402 ARCH=riscv64);                      check "026 arch riscv64 aborts" "99" "${r%%|*}"
contains "026 arch msg" "Unsupported platform: riscv64" "$r"
r=$(run_gates BOOTMODE=true MAGISK_VER_CODE=26402 ARCH=x86_64);                       check "026 arch x86_64 (not x64) aborts" "99" "${r%%|*}"

# ---------------------------------------------------------------- RULE-027
command -v unzip >/dev/null && command -v zip >/dev/null && command -v sha256sum >/dev/null \
  || { echo "FATAL: unzip/zip/sha256sum required for RULE-027 tests"; exit 2; }

# verify.sh calls `sha256sum -c -s -` (toybox/busybox on-device). GNU coreutils has no -s
# (it is --status), so on such hosts a wrapper that translates -s is put first on PATH.
SHIM="$WORK/shim"; mkdir -p "$SHIM"
REAL_SHA=$(command -v sha256sum)
if ! echo "x" | "$REAL_SHA" -c -s - >/dev/null 2>&1 && "$REAL_SHA" --help 2>&1 | grep -q -- '--status'; then
  printf '#!/bin/sh\nargs=""\nfor a in "$@"; do [ "$a" = "-s" ] && a="--status"; args="$args $a"; done\nexec %s $args\n' "$REAL_SHA" > "$SHIM/sha256sum"
  chmod +x "$SHIM/sha256sum"
fi
BASEPATH="$SHIM:$BASEPATH"

mk_zip() { # mk_zip <dir-with-content> <zipfile>
  ( cd "$1" && zip -q -r "$2" . ) || { echo "FATAL: zip failed"; exit 2; }
}
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

# run_verify <zip> <file-in-zip>   -> "<rc>|<output>"; sources the real verify.sh then calls extract
run_verify() {
  local tmp="$WORK/vt.$CASES" out rc
  rm -rf "$tmp"; mkdir -p "$tmp/out"
  out=$(env -i PATH="$BASEPATH" TMPDIR="$tmp" ZIPFILE="$1" bash -c '
      ui_print() { echo "$*"; }; abort() { echo "ABORT: $*"; exit 99; }
      . "$0"; extract "$ZIPFILE" "$1" "$TMPDIR/out"; echo "EXTRACT_OK"' "$SRC/verify.sh" "$2" 2>/dev/null)
  rc=$?
  echo "$rc|$out"
}

S="$WORK/zsrc"; rm -rf "$S"; mkdir -p "$S/META-INF/com/google/android" "$S/lib"
printf 'payload-one' > "$S/lib/a.so"
printf 'payload-two' > "$S/lib/b.so"
printf 'payload-three' > "$S/c.bin"
printf '#!/bin/sh\n' > "$S/META-INF/com/google/android/update-binary"
sha_of "$S/lib/a.so" > "$S/lib/a.so.sha256"
echo 0000000000000000000000000000000000000000000000000000000000000000 > "$S/lib/b.so.sha256"   # wrong hash
# c.bin: no sidecar at all
mk_zip "$S" "$WORK/t.zip"

r=$(run_verify "$WORK/t.zip" lib/a.so);   check "027 matching sidecar verifies" "0" "${r%%|*}"
contains "027 verified msg" "Verified lib/a.so" "$r"
contains "027 extract returns" "EXTRACT_OK" "$r"
r=$(run_verify "$WORK/t.zip" lib/b.so);   check "027 mismatching hash aborts" "99" "${r%%|*}"
contains "027 mismatch msg" "Failed to verify lib/b.so" "$r"
contains "027 corrupted advice" "This zip may be corrupted" "$r"
r=$(run_verify "$WORK/t.zip" c.bin);      check "027 missing sidecar aborts" "99" "${r%%|*}"
contains "027 missing sidecar msg" "c.bin.sha256 not exists" "$r"
r=$(run_verify "$WORK/t.zip" lib/none.so); check "027 missing file aborts" "99" "${r%%|*}"
contains "027 missing file msg" "lib/none.so not exists" "$r"

# update-binary: with sidecar it is verified; without it, verification is skipped and the install continues.
verify_only() { # verify_only <zip> -> "<rc>|<output>" of sourcing verify.sh alone
  local tmp="$WORK/vo.$CASES"; rm -rf "$tmp"; mkdir -p "$tmp"
  local out rc
  out=$(env -i PATH="$BASEPATH" TMPDIR="$tmp" ZIPFILE="$1" bash -c '
      ui_print() { echo "$*"; }; abort() { echo "ABORT: $*"; exit 99; }
      . "$0"; echo SOURCED_OK' "$SRC/verify.sh" 2>/dev/null)
  rc=$?; echo "$rc|$out"
}
r=$(verify_only "$WORK/t.zip");           check "027 update-binary without sidecar continues" "0" "${r%%|*}"
contains "027 update-binary unverified note" "Download from Magisk app" "$r"
sha_of "$S/META-INF/com/google/android/update-binary" > "$S/META-INF/com/google/android/update-binary.sha256"
mk_zip "$S" "$WORK/t2.zip"
r=$(verify_only "$WORK/t2.zip");          check "027 update-binary good sidecar verifies" "0" "${r%%|*}"
contains "027 update-binary verified" "Verified META-INF/com/google/android/update-binary" "$r"
echo ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000 > "$S/META-INF/com/google/android/update-binary.sha256"
mk_zip "$S" "$WORK/t3.zip"
r=$(verify_only "$WORK/t3.zip");          check "027 update-binary bad sidecar aborts" "99" "${r%%|*}"
contains "027 update-binary mismatch msg" "Failed to verify META-INF/com/google/android/update-binary" "$r"

# junk_paths=true: file lands flat in dir and is checked against the basename sidecar.
tmp="$WORK/jp"; mkdir -p "$tmp/out"
out=$(env -i PATH="$BASEPATH" TMPDIR="$tmp" ZIPFILE="$WORK/t.zip" bash -c '
    ui_print() { echo "$*"; }; abort() { echo "ABORT: $*"; exit 99; }
    . "$0"; extract "$ZIPFILE" lib/a.so "$TMPDIR/out" true; ls "$TMPDIR/out"' "$SRC/verify.sh" 2>/dev/null)
contains "027 junk_paths flattens to basename" "a.so" "$out"
check "027 junk_paths no subdir" "0" "$([ -d "$tmp/out/lib" ] && echo 1 || echo 0)"

echo "installer cases executed: $CASES (pass $PASS, fail $FAIL)"
[ "$CASES" -ge 40 ] || { echo "FAIL: fewer cases ran than expected"; exit 1; }
[ "$FAIL" -eq 0 ]
