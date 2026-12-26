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
  printf '%s\n' "$STATUS_JSON" | /system/bin/awk '
    function jstr(k) { return match($0, "\"" k "\":\"[^\"]*\"") ? substr($0, RSTART+length(k)+4, RLENGTH-length(k)-5) : "" }
    function jnum(k) { return match($0, "\"" k "\":[0-9]+") ? substr($0, RSTART+length(k)+3, RLENGTH-length(k)-3) : "" }
    {
      if (ver == "" && (v = jstr("version")) != "") ver = v
      if (lkm == "" && (v = jnum("lkm")) != "") lkm = v
      if (sus == "" && (v = jstr("susfs")) != "") sus = v
    }
    END {
      printf "Version: %s\nLKM: %s · SUSFS: %s\n", (ver != "" ? ver : "unknown"), (lkm == "1" ? "loaded" : "off"), (sus != "" ? sus : "none")
    }
  '
fi

if [ -n "$DIAG_JSON" ]; then
  printf '%s\n' "$DIAG_JSON" | /system/bin/awk '
    function jstr(k) { return match($0, "\"" k "\":\"[^\"]*\"") ? substr($0, RSTART+length(k)+4, RLENGTH-length(k)-5) : "" }
    function jnum(k) { return match($0, "\"" k "\":[0-9]+") ? substr($0, RSTART+length(k)+3, RLENGTH-length(k)-3) : "" }
    {
      if (mode == "" && (v = jstr("mode")) != "") mode = v
      if (traced == "" && (v = jnum("traced")) != "") traced = v
      if (comp == "" && (v = jnum("zn_companion")) != "") comp = v
      if (warns == "" && (v = jnum("warns")) != "") warns = v
      if (errs == "" && (v = jnum("errors")) != "") errs = v
    }
    END {
      printf "Monitor: %s · Companion: %s · Traced spawners: %s\nCounters: %s warnings · %s errors\n", \
        (mode != "" ? mode : "unknown"), (comp == "1" ? "up" : "down"), (traced != "" ? traced : "?"), \
        (warns != "" ? warns : "0"), (errs != "" ? errs : "0")
    }
  '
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
