

# --- boot-loop auto-safe-mode guard -----------------------------------------
# Counts incomplete boots; cleared by service.sh once sys.boot_completed=1.
# After 3 consecutive incomplete boots, disable HyperOS hooks and LKM stealth.
if [ -n "$MODDIR" ] && [ -d "$MODDIR" ]; then
BOOT_COUNT_FILE="$MODDIR/.boot_attempts"
BOOT_ATTEMPTS=0
if [ -f "$BOOT_COUNT_FILE" ]; then
  BOOT_ATTEMPTS=$(/system/bin/cat "$BOOT_COUNT_FILE" 2>/dev/null || true)
  case "$BOOT_ATTEMPTS" in ''|*[!0-9]*) BOOT_ATTEMPTS=0 ;; esac
fi
BOOT_ATTEMPTS=$((BOOT_ATTEMPTS + 1))
printf '%s\n' "$BOOT_ATTEMPTS" > "$BOOT_COUNT_FILE" 2>/dev/null || true
if [ "$BOOT_ATTEMPTS" -ge 3 ]; then
  /system/bin/touch "$MODDIR/skip_hyos" "$MODDIR/stealth_disabled" "$MODDIR/.auto_safe_mode" 2>/dev/null || true
fi

# Bound every external call so a hung ksud/susfs can never stall post-fs-data.
ZN_TMO=""
[ -x /system/bin/timeout ] && ZN_TMO="/system/bin/timeout 8"

# --- kernel stealth module --------------------------------------------------
/system/bin/rm -f "$MODDIR/.lkm_err" 2>/dev/null || true
if [ -f "$MODDIR/zn_spoof.ko" ] && [ -x /data/adb/ksu/bin/ksud ]; then
  if [ ! -f "$MODDIR/stealth_disabled" ]; then
    LKM_OUT=$($ZN_TMO /data/adb/ksu/bin/ksud insmod "$MODDIR/zn_spoof.ko" 2>&1) || {
      printf '%s\n' "${LKM_OUT:-insmod failed}" > "$MODDIR/.lkm_err" 2>/dev/null || true
    }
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
  [ -e /dev/zn_exec ] && $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB add_sus_path /dev/zn_exec 2>/dev/null || true
  $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB hide_sus_mnts_for_non_su_procs 1 2>/dev/null || true
  $ZN_TMO "$SUSFS_BIN" $SUSFS_SUB enable_avc_log_spoofing 1 2>/dev/null || true
fi
if [ -x /data/adb/ksu/bin/ksud ] && [ ! -f "$MODDIR/stealth_disabled" ] && [ ! -f "$MODDIR/.auto_safe_mode" ] && [ ! -f "$MODDIR/ksu_features_disabled" ]; then
  $ZN_TMO /data/adb/ksu/bin/ksud feature set selinux_hide 1 2>/dev/null || true
  $ZN_TMO /data/adb/ksu/bin/ksud feature set kernel_umount 1 2>/dev/null || true
  $ZN_TMO /data/adb/ksu/bin/ksud feature set sulog 0 2>/dev/null || true
  $ZN_TMO /data/adb/ksu/bin/ksud feature set adb_root 0 2>/dev/null || true
fi
fi
# ---------------------------------------------------------------------------
