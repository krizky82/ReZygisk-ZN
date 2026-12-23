#!/bin/sh
# Host tests for the boot-loop guard (RULE-001) in combined/overlay/{susfs-post-fs-data,bootguard-service}.sh.
# The two shell functions are cut out of the overlays by their ">>>/<<<" markers and sourced; the only
# change made to them is dropping the "/system/bin/" prefix so they run with the host's tools.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OV="$HERE/../overlay"
if [ -n "${TMPDIR:-}" ]; then
  TBASE="$TMPDIR"
elif [ -d /tmp ]; then
  TBASE=/tmp
else
  TBASE=/data/data/com.termux/files/usr/tmp
fi
T="$TBASE/zn-bootguard-test.$$"
mkdir -p "$T" || exit 2
trap 'rm -rf "$T"' EXIT

extract() { # file marker
  sed -n "/^# >>> $2\$/,/^# <<< $2\$/p" "$1" | sed 's|/system/bin/||g'
}
extract "$OV/susfs-post-fs-data.sh" zn_bootguard_boot_start > "$T/fns.sh"
extract "$OV/bootguard-service.sh" zn_bootguard_boot_ok >> "$T/fns.sh"
extract "$OV/susfs-post-fs-data.sh" zn_lkm_pin_ok >> "$T/fns.sh"
grep -q '^zn_bootguard_boot_start()' "$T/fns.sh" && grep -q '^zn_bootguard_boot_ok()' "$T/fns.sh" && grep -q '^zn_lkm_pin_ok()' "$T/fns.sh" || { echo "FATAL: guard functions not found in overlays"; exit 2; }
. "$T/fns.sh"

pass=0; fail=0
check() { # description, condition result (0 = ok)
  if [ "$2" -eq 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: $1"; fi
}
has() { [ -f "$D/$1" ]; }
newdir() { D="$T/m$((n=${n:-0}+1))"; mkdir -p "$D"; }
bad_boot() { zn_bootguard_boot_start "$D"; }      # boot starts and never completes
good_boot() { zn_bootguard_boot_start "$D"; zn_bootguard_boot_ok "$D"; }

# 1. Two incomplete boots do nothing; the third trips both flags and lists them.
newdir; bad_boot; bad_boot
has skip_hyos; check "no flags after 2 incomplete boots" $((! $?))
bad_boot
has skip_hyos && has stealth_disabled && has .auto_safe_mode; check "3rd incomplete boot sets flags and marker" $?
[ "$(sort "$D/.auto_safe_mode" | tr '\n' ' ')" = "skip_hyos stealth_disabled " ]; check "marker lists the flags the guard created" $?
[ "$(cat "$D/.boot_attempts")" = "3" ]; check "counter is 3" $?

# 2. Good boots in safe mode: not lifted after 1 or 2, lifted after 3 consecutive.
good_boot; has skip_hyos; check "still on after 1 good boot" $?
good_boot; has skip_hyos; check "still on after 2 good boots" $?
has .boot_attempts; check "completed boot clears the counter" $((! $?))
good_boot
has skip_hyos || has stealth_disabled || has .auto_safe_mode || has .good_boots; check "all lifted after 3 good boots" $((! $?))

# 3. An incomplete boot in between breaks the run.
newdir; bad_boot; bad_boot; bad_boot
good_boot; good_boot; bad_boot; good_boot; good_boot
has skip_hyos; check "run broken by an incomplete boot: still on after 2 more" $?
good_boot
has skip_hyos; check "needs 3 consecutive good boots again (3rd lifts)" $((! $?))

# 4. Flags the owner set by hand are never lifted.
newdir; touch "$D/skip_hyos"; bad_boot; bad_boot; bad_boot
[ "$(cat "$D/.auto_safe_mode")" = "stealth_disabled" ]; check "marker lists only the flag the guard created" $?
good_boot; good_boot; good_boot
has skip_hyos; check "owner's skip_hyos kept" $?
has stealth_disabled; check "guard's stealth_disabled lifted" $((! $?))
has .auto_safe_mode; check "marker removed" $((! $?))

# 5. A normal boot with no safe mode leaves no state.
newdir; good_boot; good_boot
ls -A "$D" | grep -q .; check "no files left by normal boots" $((! $?))

# 6. Non-numeric or empty counter counts as 0.
newdir; printf 'abc' > "$D/.boot_attempts"; zn_bootguard_boot_start "$D"
[ "$(cat "$D/.boot_attempts")" = "1" ]; check "non-numeric counter becomes 1" $?
newdir; : > "$D/.boot_attempts"; zn_bootguard_boot_start "$D"
[ "$(cat "$D/.boot_attempts")" = "1" ]; check "empty counter becomes 1" $?

# 7. Legacy empty marker (older guard): marker lifted after 3 good boots, flags untouched.
newdir; touch "$D/.auto_safe_mode" "$D/skip_hyos" "$D/stealth_disabled"
good_boot; good_boot; good_boot
has .auto_safe_mode; check "legacy marker lifted" $((! $?))
has skip_hyos && has stealth_disabled; check "legacy flags left alone" $?

# 8. A tampered marker cannot make the guard delete anything but the two flags.
newdir; mkdir -p "$D/sub"; touch "$D/victim" "$D/skip_hyos"
printf '../victim\nvictim\nskip_hyos\n' > "$D/.auto_safe_mode"
good_boot; good_boot; good_boot
has victim; check "unlisted names are never removed" $?
has skip_hyos; check "listed known flag removed" $((! $?))

# 9. zn_spoof.ko pin: only the exact packaged bytes may be loaded.
newdir; printf 'good-module' > "$D/zn_spoof.ko"
PIN=$(sha256sum "$D/zn_spoof.ko" | { read h _; echo "$h"; })
zn_lkm_pin_ok "$D/zn_spoof.ko" "$PIN"; check "matching .ko accepted" $?
printf 'good-modulX' > "$D/zn_spoof.ko"
zn_lkm_pin_ok "$D/zn_spoof.ko" "$PIN"; check "tampered .ko rejected" $((! $?))
zn_lkm_pin_ok "$D/missing.ko" "$PIN"; check "missing .ko rejected" $((! $?))
zn_lkm_pin_ok "$D/zn_spoof.ko" ""; check "empty pin rejects" $((! $?))
zn_lkm_pin_ok "$D/zn_spoof.ko" "$(echo "$PIN" | tr a-f A-F)"; check "pin compare is exact (case)" $((! $?))

echo "bootguard cases executed: $((pass + fail)) (pass $pass, fail $fail)"
[ $((pass + fail)) -ge 20 ] || { echo "too few cases executed"; exit 1; }
[ "$fail" -eq 0 ]
