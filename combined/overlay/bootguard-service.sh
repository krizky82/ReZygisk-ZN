
# --- boot-loop guard reset --------------------------------------------------
# Clear the incomplete-boot counter once Android reaches sys.boot_completed=1.
if [ -n "$MODDIR" ] && [ -d "$MODDIR" ]; then
(
  set +e
  i=0
  while [ "$i" -lt 200 ]; do
    if [ "$(/system/bin/getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
      /system/bin/rm -f "$MODDIR/.boot_attempts" 2>/dev/null || true
      break
    fi
    /system/bin/sleep 3
    i=$((i + 1))
  done
) </dev/null >/dev/null 2>&1 &
fi
# ---------------------------------------------------------------------------
