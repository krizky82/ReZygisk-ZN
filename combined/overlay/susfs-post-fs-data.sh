

# --- kernel stealth module --------------------------------------------------
if [ -f "$MODDIR/zn_spoof.ko" ] && [ -x /data/adb/ksu/bin/ksud ]; then
  [ ! -f "$MODDIR/stealth_disabled" ] && /data/adb/ksu/bin/ksud insmod "$MODDIR/zn_spoof.ko" 2>/dev/null || true
fi
# --- SUSFS / KernelSU stealth integration -----------------------------------
# Hide this module's binaries and tree from untrusted apps, and keep the
# relevant KernelSU hardening flags enabled on every boot.
SUSFS_BIN=""
SUSFS_SUB=""
if [ -x /data/adb/ksu/bin/ksud ]; then
  SUSFS_BIN=/data/adb/ksu/bin/ksud
  SUSFS_SUB=susfs
elif [ -x /data/adb/ksu/bin/ksu_susfs ]; then
  SUSFS_BIN=/data/adb/ksu/bin/ksu_susfs
fi
if [ -n "$SUSFS_BIN" ]; then
  for lib in lib64/libzygisk.so lib64/libzygisk_zn.so bin/zygisk-ptrace64 bin/zygiskd64; do
    if [ -f "$MODDIR/$lib" ]; then
      "$SUSFS_BIN" $SUSFS_SUB add_sus_map "$MODDIR/$lib" 2>/dev/null || true
    fi
  done
  "$SUSFS_BIN" $SUSFS_SUB add_sus_path "$MODDIR" 2>/dev/null || true
  "$SUSFS_BIN" $SUSFS_SUB hide_sus_mnts_for_non_su_procs 1 2>/dev/null || true
  "$SUSFS_BIN" $SUSFS_SUB enable_avc_log_spoofing 1 2>/dev/null || true
fi
if [ -x /data/adb/ksu/bin/ksud ]; then
  /data/adb/ksu/bin/ksud feature set selinux_hide 1 2>/dev/null || true
  /data/adb/ksu/bin/ksud feature set kernel_umount 1 2>/dev/null || true
  /data/adb/ksu/bin/ksud feature set sulog 0 2>/dev/null || true
  /data/adb/ksu/bin/ksud feature set adb_root 0 2>/dev/null || true
fi
# ---------------------------------------------------------------------------
