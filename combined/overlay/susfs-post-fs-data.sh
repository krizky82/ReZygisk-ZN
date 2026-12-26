

# --- boot-loop auto-safe-mode guard -----------------------------------------
# Counts incomplete boots; cleared by service.sh once sys.boot_completed=1.
# After 3 consecutive incomplete boots, disable HyperOS hooks and LKM stealth. Flags the guard
# creates are listed in .auto_safe_mode so service.sh can lift exactly those after 3 good boots;
# flags the owner set by hand are never listed and never lifted.
# >>> zn_bootguard_boot_start
zn_bootguard_boot_start() {
  _zd="$1"
  _zn=0
  if [ -f "$_zd/.boot_attempts" ]; then
    _zn=$(/system/bin/cat "$_zd/.boot_attempts" 2>/dev/null || true)
    case "$_zn" in ''|*[!0-9]*) _zn=0 ;; esac
    # The previous boot never completed (even if .boot_attempts was truncated): break the streak.
    /system/bin/rm -f "$_zd/.good_boots" 2>/dev/null || true
  fi
  _zn=$((_zn + 1))
  printf '%s\n' "$_zn" > "$_zd/.boot_attempts" 2>/dev/null || true
  if [ "$_zn" -ge 3 ]; then
    : >> "$_zd/.auto_safe_mode" 2>/dev/null || true
    for _zf in skip_hyos stealth_disabled; do
      if [ ! -f "$_zd/$_zf" ]; then
        /system/bin/touch "$_zd/$_zf" 2>/dev/null && printf '%s\n' "$_zf" >> "$_zd/.auto_safe_mode" 2>/dev/null || true
      fi
    done
  fi
  /system/bin/sync 2>/dev/null || true
}
# <<< zn_bootguard_boot_start
# >>> zn_lkm_pin_ok
# Pin check for zn_spoof.ko: build.py bakes the packaged module's SHA-256 into this script, and the
# module is only loaded when the file on disk still matches. This catches a corrupt or half-applied
# update; it is not a defence against a root attacker, who can also edit this script.
# Returns 0 when "$1" hashes to "$2". An update is a new zip, which carries a new pin.
zn_lkm_pin_ok() {
  _zk="$1"
  _zp="$2"
  [ -n "$_zp" ] || return 1
  _zh=$(/system/bin/sha256sum "$_zk" 2>/dev/null) || return 1
  _zh=${_zh%% *}
  [ -n "$_zh" ] && [ "$_zh" = "$_zp" ]
}
# <<< zn_lkm_pin_ok
# The "if" below stays open: it wraps the rest of this overlay (closed by build.py's end marker).
if [ -n "$MODDIR" ] && [ -d "$MODDIR" ]; then
zn_bootguard_boot_start "$MODDIR"

# Bound every external call so a hung ksud/susfs can never stall post-fs-data.
ZN_TMO=""
[ -x /system/bin/timeout ] && ZN_TMO="/system/bin/timeout 8"

# --- kernel stealth module --------------------------------------------------
/system/bin/rm -f "$MODDIR/.lkm_err" 2>/dev/null || true
if [ -f "$MODDIR/zn_spoof.ko" ] && { [ -x /data/adb/ksu/bin/ksud ] || [ -x /system/bin/insmod ]; }; then
  if [ ! -f "$MODDIR/stealth_disabled" ]; then
    if zn_lkm_pin_ok "$MODDIR/zn_spoof.ko" "@ZN_KO_SHA256@"; then
      if [ -x /data/adb/ksu/bin/ksud ]; then
        LKM_OUT=$($ZN_TMO /data/adb/ksu/bin/ksud insmod "$MODDIR/zn_spoof.ko" 2>&1) || {
          printf '%s\n' "${LKM_OUT:-insmod failed}" > "$MODDIR/.lkm_err" 2>/dev/null || true
        }
      else
        LKM_OUT=$($ZN_TMO /system/bin/insmod "$MODDIR/zn_spoof.ko" 2>&1) || {
          printf '%s\n' "${LKM_OUT:-insmod failed}" > "$MODDIR/.lkm_err" 2>/dev/null || true
        }
      fi
    else
      printf '%s\n' "zn_spoof.ko does not match the SHA-256 pinned at build time; not loaded (reinstall the module zip)" > "$MODDIR/.lkm_err" 2>/dev/null || true
    fi
  fi
fi
# --- SUSFS / KernelSU stealth integration -----------------------------------
# Hide this module's binaries and tree from untrusted apps, and keep the
# relevant KernelSU hardening flags enabled on every boot (touch
# $MODDIR/ksu_features_disabled to leave the global KernelSU features alone).
SUSFS_BIN=""
SUSFS_SUB=""
if [ -x /data/adb/ksu/bin/ksud ]; then
  case "$($ZN_TMO /data/adb/ksu/bin/ksud susfs show version 2>/dev/null | /system/bin/head -n 1)" in
    v[0-9]*)
      SUSFS_BIN=/data/adb/ksu/bin/ksud
      SUSFS_SUB=susfs
      ;;
  esac
fi
if [ -z "$SUSFS_BIN" ] && [ -x /data/adb/ksu/bin/ksu_susfs ]; then
  case "$($ZN_TMO /data/adb/ksu/bin/ksu_susfs show version 2>/dev/null | /system/bin/head -n 1)" in
    v[0-9]*)
      SUSFS_BIN=/data/adb/ksu/bin/ksu_susfs
      ;;
  esac
fi
if [ -n "$SUSFS_BIN" ] && [ ! -f "$MODDIR/susfs_disabled" ] && [ ! -f "$MODDIR/.auto_safe_mode" ]; then
  for lib in lib64/libzygisk.so lib64/libzygisk_zn.so bin/zygisk-ptrace64 bin/zygiskd64; do
    if [ -f "$MODDIR/$lib" ]; then
      $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB add_sus_map "$MODDIR/$lib" 2>/dev/null || true
    fi
  done
  $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB add_sus_path "$MODDIR" 2>/dev/null || true
  $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB add_sus_path /data/adb/rezygisk-zn 2>/dev/null || true
  for _sp in /dev/zn_exec /sys/class/misc/zn_exec /sys/devices/virtual/misc/zn_exec /sys/module/zn_spoof; do
    [ -e "$_sp" ] && $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB add_sus_path "$_sp" 2>/dev/null || true
  done
  $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB hide_sus_mnts_for_non_su_procs 1 2>/dev/null || true
  # Persist it too: the runtime flag resets on boot, and KSU module bind
  # mounts (mnt_id >= 2000000000, root path /adb/modules/...) stay visible in
  # Android 17's zygote_next native isolated process until SUSFS filters them.
  if $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB config hide_sus_mnts_for_non_su_procs add 2>/dev/null; then
    /system/bin/touch "$MODDIR/.susfs_hide_mnts_persisted" 2>/dev/null || true
  fi
  $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB enable_avc_log_spoofing 1 2>/dev/null || true
elif [ -n "$SUSFS_BIN" ] && [ -f "$MODDIR/.susfs_hide_mnts_persisted" ]; then
  if $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB config hide_sus_mnts_for_non_su_procs remove 2>/dev/null; then
    /system/bin/rm -f "$MODDIR/.susfs_hide_mnts_persisted" 2>/dev/null || true
  fi
fi
if [ -x /data/adb/ksu/bin/ksud ] && [ ! -f "$MODDIR/stealth_disabled" ] && [ ! -f "$MODDIR/.auto_safe_mode" ] && [ ! -f "$MODDIR/ksu_features_disabled" ]; then
  $ZN_TMO /data/adb/ksu/bin/ksud feature set selinux_hide 1 2>/dev/null || true
  $ZN_TMO /data/adb/ksu/bin/ksud feature set sulog 0 2>/dev/null || true
  $ZN_TMO /data/adb/ksu/bin/ksud feature set adb_root 0 2>/dev/null || true
fi
fi
# ---------------------------------------------------------------------------
