# Restore KernelSU feature values captured before this module changed them.
# Included by post-fs-data.sh when stealth is disabled, and by uninstall.sh.
RESTORE_MODDIR=${MODDIR:-/data/adb/modules/rezygisk-zn}
KSU_FEATURE_CFG=/data/adb/ksu/.feature_config
KSU_FEATURE_BAK="$RESTORE_MODDIR/ksu_feature_config.bak"
if [ -f "$KSU_FEATURE_BAK" ] && [ -x /data/adb/ksu/bin/ksud ]; then
  cp "$KSU_FEATURE_BAK" "$KSU_FEATURE_CFG" 2>/dev/null || true
  /data/adb/ksu/bin/ksud feature load 2>/dev/null || true
fi
