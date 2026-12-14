#!/system/bin/sh
# Diagnostics feed for the WebUI: processes, HyperOS hook state and log counters (read-only).
clean() { printf '%s' "$1" | /system/bin/tr -d '[:cntrl:]"\\'; }
G=/system/bin/grep

procs=''
# One ps call (walking /proc entry by entry takes seconds on a busy device).
set -f
PSOUT=$(/system/bin/ps -A -o PID,RSS,ARGS 2>/dev/null | $G -E 'zygisk-ptrace64|zygiskd64' | $G -v ' grep ' | $G -v 'sh -c ')
OLDIFS=$IFS
IFS='
'
for line in $PSOUT; do
  IFS=$OLDIFS
  set -- $line
  pid=$1; rss=$2; shift 2
  case "$pid" in ''|*[!0-9]*) IFS='
'; continue ;; esac
  case "$rss" in ''|*[!0-9]*) rss=0 ;; esac
  name="$*"
  procs="$procs{\"pid\":$pid,\"name\":\"$(clean "$name")\",\"rss_kb\":$rss},"
  IFS='
'
done
IFS=$OLDIFS
set +f
procs=${procs%,}

LOGDIR=/data/adb/lspd/log
log=$(/system/bin/ls -t "$LOGDIR"/verbose_*.log 2>/dev/null | /system/bin/head -n 1)
broker=0; fork=0; setctx=0; inl=0; direct=0; failed=0; rejects=0; warns=0; errs=0
if [ -n "$log" ]; then
  $G -aq 'hyos: companion broker up' "$log" && broker=1
  $G -aq 'hyos: PLT hooked fork' "$log" && fork=1
  $G -aq 'hyos: PLT hooked selinux_android_setcontext' "$log" && setctx=1
  $G -aq 'hyos: inline hooked pthread_setname_np' "$log" && inl=1
  direct=$($G -ac "direct companion '.*' -> fd=[0-9]" "$log")
  failed=$($G -ac 'Failed to connect HyperOS' "$log")
  rejects=$($G -ac 'app-connect rejected' "$log")
  warns=$($G -aEc '\] W/zygisk|\] W/zygiskd' "$log")
  errs=$($G -aEc '\] E/zygisk|\] E/zygiskd' "$log")
fi
skip=0; [ -f /data/adb/modules/rezygisk-zn/skip_hyos ] && skip=1
up=$(/system/bin/cut -d' ' -f1 /proc/uptime | /system/bin/cut -d. -f1)

printf '{"procs":[%s],"hooks":{"broker":%s,"fork":%s,"setcontext":%s,"setname":%s,"skipped":%s},"counters":{"direct":%s,"failed":%s,"rejects":%s,"warns":%s,"errors":%s},"uptime":%s}\n' \
  "$procs" "$broker" "$fork" "$setctx" "$inl" "$skip" "${direct:-0}" "${failed:-0}" "${rejects:-0}" "${warns:-0}" "${errs:-0}" "${up:-0}"
