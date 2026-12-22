#!/system/bin/sh
# Diagnostics feed for the WebUI: processes, HyperOS hook state and log counters (read-only).
clean() {
  case "$1" in
    *[![:print:]]*|*'"'*|*\\*) printf '%s' "$1" | /system/bin/tr -d '[:cntrl:]"\\' ;;
    *) printf '%s' "$1" ;;
  esac
}
G=/system/bin/grep

procs=''
lingering_tracer=0
zn_companion=0
# One ps call (walking /proc entry by entry takes seconds on a busy device).
set -f
PSOUT=$(/system/bin/ps -A -o PID,RSS,ARGS 2>/dev/null | $G -E '[z]ygisk-ptrace64|[z]ygiskd64' | $G -v 'sh -c ')
OLDIFS=$IFS
IFS='
'
for line in $PSOUT; do
  IFS=$OLDIFS
  set -- $line
  if [ "$#" -lt 2 ]; then IFS='
'; continue; fi
  pid=$1; rss=$2; shift 2
  case "$pid" in ''|*[!0-9]*) IFS='
'; continue ;; esac
  case "$rss" in ''|*[!0-9]*) rss=0 ;; esac
  name="$*"
  case "$name" in
    *trace-zn*) lingering_tracer=$((lingering_tracer + 1)) ;;
    *zn-companion*) zn_companion=1 ;;
  esac
  procs="$procs{\"pid\":$pid,\"name\":\"$(clean "$name")\",\"rss_kb\":$rss},"
  IFS='
'
done
IFS=$OLDIFS
set +f
procs=${procs%,}

traced=0
for p in $(/system/bin/pidof usap64 hyos_spawner 2>/dev/null); do
  tp=$(/system/bin/awk '/^TracerPid:/{print $2; exit}' "/proc/$p/status" 2>/dev/null)
  case "$tp" in ''|0) ;; *) traced=$((traced + 1)) ;; esac
done
lkm=0
if $G -q '^zn_spoof ' /proc/modules 2>/dev/null; then lkm=1; fi

LOGDIR=/data/adb/lspd/log
log=$(/system/bin/ls -t "$LOGDIR"/verbose_*.log 2>/dev/null | /system/bin/head -n 1)
broker=0; fork=0; setctx=0; inl=0; direct=0; failed=0; rejects=0; warns=0; errs=0
respawns=0; busy_retries=0
scan_log() {
  /system/bin/awk '
    /hyos: companion broker up/ { broker=1 }
    /hyos: PLT hooked fork/ { fork=1 }
    /hyos: PLT hooked selinux_android_setcontext/ { setctx=1 }
    /hyos: inline hooked pthread_setname_np/ { inl=1 }
    /direct companion \047.*\047 -> fd=[0-9]/ { direct++ }
    /Failed to connect HyperOS/ { failed++ }
    /app-connect rejected/ { rejects++ }
    /\] W\/zygiskd?/ { warns++ }
    /\] E\/zygiskd?/ { errs++ }
    END { printf "%d %d %d %d %d %d %d %d %d\n", broker+0, fork+0, setctx+0, inl+0, direct+0, failed+0, rejects+0, warns+0, errs+0 }
  '
}
if [ -n "$log" ]; then
  # Single pass over the verbose log for HyOS hook state and log warnings/errors.
  stats=$(scan_log < "$log" 2>/dev/null)
  if [ -n "$stats" ]; then
    set -- $stats
    broker=$1; fork=$2; setctx=$3; inl=$4; direct=$5; failed=$6; rejects=$7; warns=$8; errs=$9
  fi
fi
# The verbose log rolls over: if it no longer shows the hooks, look at the live logcat too.
if [ "$broker$fork$setctx$inl" != "1111" ]; then
  lstats=$(/system/bin/logcat -d -v threadtime -t 6000 2>/dev/null | $G -a 'hyos:' | scan_log 2>/dev/null)
  if [ -n "$lstats" ]; then
    set -- $lstats
    [ "$1" = 1 ] && broker=1
    [ "$2" = 1 ] && fork=1
    [ "$3" = 1 ] && setctx=1
    [ "$4" = 1 ] && inl=1
  fi
fi

# Prefer daemon-owned diag.json for companion counters (independent of LSPosed logs).
DIAG_JSON=/data/adb/rezygisk-zn/diag.json
if [ -s "$DIAG_JSON" ]; then
  dstats=$(/system/bin/awk '
    {
      if (match($0, /"direct":[[:space:]]*[0-9]+/)) { v = substr($0, RSTART, RLENGTH); sub(/.*:[[:space:]]*/, "", v); d = v }
      if (match($0, /"failed":[[:space:]]*[0-9]+/)) { v = substr($0, RSTART, RLENGTH); sub(/.*:[[:space:]]*/, "", v); f = v }
      if (match($0, /"rejects":[[:space:]]*[0-9]+/)) { v = substr($0, RSTART, RLENGTH); sub(/.*:[[:space:]]*/, "", v); r = v }
      if (match($0, /"respawns":[[:space:]]*[0-9]+/)) { v = substr($0, RSTART, RLENGTH); sub(/.*:[[:space:]]*/, "", v); rs = v }
      if (match($0, /"busy_retries":[[:space:]]*[0-9]+/)) { v = substr($0, RSTART, RLENGTH); sub(/.*:[[:space:]]*/, "", v); br = v }
    }
    END { printf "%d %d %d %d %d\n", d+0, f+0, r+0, rs+0, br+0 }
  ' "$DIAG_JSON" 2>/dev/null)
  if [ -n "$dstats" ]; then
    set -- $dstats
    direct=$1; failed=$2; rejects=$3; respawns=$4; busy_retries=$5
  fi
fi
MON_JSON=/data/adb/rezygisk-zn/monitor_diag.json
mon='null'
if [ -s "$MON_JSON" ]; then
  m=$(/system/bin/cat "$MON_JSON" 2>/dev/null)
  case "$m" in
    '{'*'}') mon=$m ;;
  esac
fi
# The monitor only rewrites monitor_diag.json on the next traced stop event, so
# its "mode" field can stay stale (e.g. still "kexec" long after the LKM was
# unloaded and /dev/zn_exec disappeared). Overwrite it with the live state.
if [ "$mon" != "null" ]; then
  live_mode=ptrace
  [ -e /dev/zn_exec ] && live_mode=kexec
  mon=$(printf '%s' "$mon" | /system/bin/awk -v m="$live_mode" '{ gsub(/"mode"[[:space:]]*:[[:space:]]*"(kexec|ptrace)"/, "\"mode\":\"" m "\""); print }')
fi

skip=0; [ -f /data/adb/modules/rezygisk-zn/skip_hyos ] && skip=1
up=$(/system/bin/cut -d' ' -f1 /proc/uptime | /system/bin/cut -d. -f1)

printf '{"procs":[%s],"hooks":{"broker":%s,"fork":%s,"setcontext":%s,"setname":%s,"skipped":%s},"counters":{"direct":%s,"failed":%s,"rejects":%s,"respawns":%s,"busy_retries":%s,"warns":%s,"errors":%s},"health":{"traced":%s,"lingering_tracer":%s,"zn_companion":%s,"lkm":%s},"monitor":%s,"uptime":%s}\n' \
  "$procs" "$broker" "$fork" "$setctx" "$inl" "$skip" "${direct:-0}" "${failed:-0}" "${rejects:-0}" "${respawns:-0}" "${busy_retries:-0}" "${warns:-0}" "${errs:-0}" "$traced" "$lingering_tracer" "$zn_companion" "$lkm" "$mon" "${up:-0}"
