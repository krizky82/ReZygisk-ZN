
# --- boot-loop guard reset --------------------------------------------------
# Clear the incomplete-boot counter once Android reaches sys.boot_completed=1.
# A completed boot clears the incomplete-boot counter. While auto safe mode is on, 3 completed boots
# in a row lift the flags the guard created (it never lifts flags the owner set).
# >>> zn_bootguard_boot_ok
zn_bootguard_boot_ok() {
  _zd="$1"
  /system/bin/rm -f "$_zd/.boot_attempts" 2>/dev/null || true
  if [ ! -f "$_zd/.auto_safe_mode" ]; then
    /system/bin/rm -f "$_zd/.good_boots" 2>/dev/null || true
    return 0
  fi
  _zg=0
  if [ -f "$_zd/.good_boots" ]; then
    _zg=$(/system/bin/cat "$_zd/.good_boots" 2>/dev/null || true)
    case "$_zg" in ''|*[!0-9]*) _zg=0 ;; esac
  fi
  _zg=$((_zg + 1))
  if [ "$_zg" -ge 3 ]; then
    while IFS= read -r _zf || [ -n "$_zf" ]; do
      case "$_zf" in skip_hyos|stealth_disabled) /system/bin/rm -f "$_zd/$_zf" 2>/dev/null || true ;; esac
    done < "$_zd/.auto_safe_mode"
    /system/bin/rm -f "$_zd/.auto_safe_mode" "$_zd/.good_boots" 2>/dev/null || true
  else
    printf '%s\n' "$_zg" > "$_zd/.good_boots" 2>/dev/null || true
  fi
}
# <<< zn_bootguard_boot_ok
if [ -n "$MODDIR" ] && [ -d "$MODDIR" ]; then
(
  set +e
  i=0
  while [ "$i" -lt 200 ]; do
    if [ "$(/system/bin/getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
      zn_bootguard_boot_ok "$MODDIR"
      break
    fi
    /system/bin/sleep 3
    i=$((i + 1))
  done
) </dev/null >/dev/null 2>&1 &
fi
# ---------------------------------------------------------------------------
