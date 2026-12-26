#!/system/bin/sh
# One-tap diagnostics & bugreport action for KernelSU Manager.
MODDIR=${0%/*}
WEB="$MODDIR/webroot"

echo "=== ReZygisk + ZN Diagnostics ==="

STATUS_JSON=""
DIAG_JSON=""
if [ -r "$WEB/zn_status.sh" ]; then
  STATUS_JSON=$(/system/bin/sh "$WEB/zn_status.sh" 2>/dev/null || true)
fi
if [ -r "$WEB/zn_diag.sh" ]; then
  DIAG_JSON=$(/system/bin/sh "$WEB/zn_diag.sh" 2>/dev/null || true)
fi

if [ -n "$STATUS_JSON" ]; then
  ver=$(printf '%s' "$STATUS_JSON" | /system/bin/awk 'match($0, /"version":"[^"]*"/) { s = substr($0, RSTART+11, RLENGTH-12); print s; exit }')
  lkm=$(printf '%s' "$STATUS_JSON" | /system/bin/awk 'match($0, /"lkm":[0-9]+/) { s = substr($0, RSTART+6, RLENGTH-6); print s; exit }')
  sus=$(printf '%s' "$STATUS_JSON" | /system/bin/awk 'match($0, /"susfs":"[^"]*"/) { s = substr($0, RSTART+9, RLENGTH-10); print s; exit }')
  echo "Version: ${ver:-unknown}"
  echo "LKM: $([ "$lkm" = "1" ] && echo loaded || echo off) · SUSFS: ${sus:-none}"
fi

if [ -n "$DIAG_JSON" ]; then
  mode=$(printf '%s' "$DIAG_JSON" | /system/bin/awk 'match($0, /"mode":"[^"]*"/) { s = substr($0, RSTART+8, RLENGTH-9); print s; exit }')
  traced=$(printf '%s' "$DIAG_JSON" | /system/bin/awk 'match($0, /"traced":[0-9]+/) { s = substr($0, RSTART+9, RLENGTH-9); print s; exit }')
  comp=$(printf '%s' "$DIAG_JSON" | /system/bin/awk 'match($0, /"zn_companion":[0-9]+/) { s = substr($0, RSTART+15, RLENGTH-15); print s; exit }')
  warns=$(printf '%s' "$DIAG_JSON" | /system/bin/awk 'match($0, /"warns":[0-9]+/) { s = substr($0, RSTART+8, RLENGTH-8); print s; exit }')
  errs=$(printf '%s' "$DIAG_JSON" | /system/bin/awk 'match($0, /"errors":[0-9]+/) { s = substr($0, RSTART+9, RLENGTH-9); print s; exit }')
  echo "Monitor: ${mode:-unknown} · Companion: $([ "$comp" = "1" ] && echo up || echo down) · Traced spawners: ${traced:-?}"
  echo "Counters: ${warns:-0} warnings · ${errs:-0} errors"
fi

STAMP=$(/system/bin/date +%Y%m%d-%H%M%S 2>/dev/null || echo now)
OUTDIR=/data/adb/rezygisk-zn
[ -d "$OUTDIR" ] || OUTDIR="$MODDIR"
OUT="$OUTDIR/diag-$STAMP.txt"

(
  umask 077
  {
    echo "=== ReZygisk + ZN Diagnostic Report ($STAMP) ==="
    echo ""
    echo "--- status.json ---"
    printf '%s\n' "${STATUS_JSON:-unavailable}"
    echo ""
    echo "--- diag.json ---"
    printf '%s\n' "${DIAG_JSON:-unavailable}"
    echo ""
    echo "--- recent logs ---"
    if [ -r "$WEB/zn_logs.sh" ]; then
      /system/bin/sh "$WEB/zn_logs.sh" all 2>/dev/null || true
    fi
  } > "$OUT" 2>/dev/null
  /system/bin/chmod 0600 "$OUT" 2>/dev/null || true
)

if [ -s "$OUT" ]; then
  echo "Saved private report (0600) to: $OUT"
else
  echo "Warning: could not write report file to $OUT"
fi
