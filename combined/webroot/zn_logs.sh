#!/system/bin/sh
# Log feed for the WebUI. Argument is a fixed keyword; anything else falls back to "all".
case "$1" in
  zn)      PAT='[VDIWEF][/ ](zygisk-zn64|zygiskd-zn-companion64|zygisk-injector64)[ :]' ;;
  monitor) PAT='[VDIWEF][/ ]zygisk-ptrace64[ :]' ;;
  daemon)  PAT='[VDIWEF][/ ](zygiskd64|zygiskd-companion64|zygisk-core64)[ :]' ;;
  *)       PAT='[VDIWEF][/ ](zygisk[A-Za-z0-9_-]*|lspd|LSPosed[A-Za-z]*)[ :]' ;;
esac
G=/system/bin/grep
LOGDIR=/data/adb/lspd/log
{
  # LSPosed persists the zygisk lines across logcat rollover; use the newest files first.
  /system/bin/ls -t "$LOGDIR"/verbose_*.log 2>/dev/null | /system/bin/head -n 2 | /system/bin/tac | while IFS= read -r f; do
    [ -f "$f" ] && $G -aE "$PAT" "$f"
  done
  /system/bin/logcat -d -v threadtime -t 4000 2>/dev/null | $G -aE "$PAT"
} | /system/bin/tail -n 250
