#!/system/bin/sh
# JSON status feed for the ReZygisk + ZN WebUI.

MOD=/data/adb/modules/rezygisk-zn
STATE=/data/adb/rezygisk-zn/state.json

clean() {
  case "$1" in
    *[![:print:]]*|*'"'*|*\\*) printf '%s' "$1" | /system/bin/tr -d '[:cntrl:]"\\' ;;
    *) printf '%s' "$1" ;;
  esac
}

version=$(/system/bin/grep -m1 '^version=' "$MOD/module.prop" 2>/dev/null | /system/bin/cut -d= -f2-)
kernel=$(/system/bin/uname -r 2>/dev/null)
android=$(/system/bin/getprop ro.build.version.release 2>/dev/null)
state='{}'
if [ -s "$STATE" ]; then
  s=$(/system/bin/cat "$STATE" 2>/dev/null)
  case "$s" in
    '{'*'}') state=$s ;;
  esac
fi

zn=''
for f in /data/adb/modules/*/zn_modules.txt; do
  [ -f "$f" ] || continue
  dir=${f%/*}
  id=${dir##*/}
  name=$(/system/bin/grep -m1 '^name=' "$dir/module.prop" 2>/dev/null | /system/bin/cut -d= -f2-)
  [ -n "$name" ] || name="$id"
  ver=$(/system/bin/grep -m1 '^version=' "$dir/module.prop" 2>/dev/null | /system/bin/cut -d= -f2-)
  rules=$(/system/bin/grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | /system/bin/tr '\n' ';' | /system/bin/tr -d '"\\')
  dis=0
  [ -f "$dir/disable" ] && dis=1
  zn="$zn{\"id\":\"$(clean "$id")\",\"name\":\"$(clean "$name")\",\"version\":\"$(clean "$ver")\",\"rules\":\"$(clean "$rules")\",\"disabled\":$dis},"
done
zn=${zn%,}

zygisk=''
for f in /data/adb/modules/*/zygisk/arm64-v8a.so; do
  [ -f "$f" ] || continue
  dir=${f%/zygisk/arm64-v8a.so}
  id=${dir##*/}
  case "$id" in rezygisk|rezygisk-zn) continue ;; esac
  name=$(/system/bin/grep -m1 '^name=' "$dir/module.prop" 2>/dev/null | /system/bin/cut -d= -f2-)
  [ -n "$name" ] || name="$id"
  ver=$(/system/bin/grep -m1 '^version=' "$dir/module.prop" 2>/dev/null | /system/bin/cut -d= -f2-)
  dis=0
  [ -f "$dir/disable" ] && dis=1
  zygisk="$zygisk{\"id\":\"$(clean "$id")\",\"name\":\"$(clean "$name")\",\"version\":\"$(clean "$ver")\",\"disabled\":$dis},"
done
zygisk=${zygisk%,}

zn_status='{}'
if [ -s /data/adb/rezygisk-zn/zn_status.json ]; then
  zs=$(/system/bin/cat /data/adb/rezygisk-zn/zn_status.json 2>/dev/null)
  case "$zs" in
    '{'*'}') zn_status=$zs ;;
  esac
fi

lkm=0
if /system/bin/grep -q '^zn_spoof ' /proc/modules 2>/dev/null; then lkm=1; fi

lkm_enabled=0
if [ ! -f "$MOD/stealth_disabled" ]; then lkm_enabled=1; fi

lkm_err=''
if [ "$lkm" -eq 0 ] && [ -s "$MOD/.lkm_err" ]; then
  lkm_err=$(/system/bin/head -n 1 "$MOD/.lkm_err" 2>/dev/null)
fi

KSUD=${KSUD:-/data/adb/ksu/bin/ksud}
KSU_SUSFS=${KSU_SUSFS:-/data/adb/ksu/bin/ksu_susfs}

susfs_supported=0
susfs=unsupported
for tool in "$KSUD" "$KSU_SUSFS"; do
  [ -x "$tool" ] || continue
  case "$tool" in
    ksud|*/ksud) ver=$("$tool" susfs show version 2>/dev/null | /system/bin/head -1) ;;
    *) ver=$("$tool" show version 2>/dev/null | /system/bin/head -1) ;;
  esac
  case "$ver" in
    v[0-9]*)
      susfs_supported=1
      susfs="$ver"
      break
      ;;
  esac
done
if [ "$susfs_supported" -eq 0 ] && [ ! -x "$KSUD" ] && [ ! -x "$KSU_SUSFS" ]; then
  susfs="tool unavailable"
fi

susfs_enabled=0
if [ ! -f "$MOD/susfs_disabled" ]; then susfs_enabled=1; fi

flag=0
if [ -f "$MOD/znnext_disabled" ]; then flag=1; fi

skip_hyos=0
if [ -f "$MOD/skip_hyos" ]; then skip_hyos=1; fi

auto_safe_mode=0
if [ -f "$MOD/.auto_safe_mode" ]; then auto_safe_mode=1; fi

printf '{"state":%s,"version":"%s","kernel":"%s","android":"%s","zygisk":[%s],"zn":[%s],"zn_status":%s,"lkm":%s,"lkm_enabled":%s,"lkm_err":"%s","susfs_supported":%s,"susfs_enabled":%s,"susfs":"%s","flag":%s,"skip_hyos":%s,"auto_safe_mode":%s}\n' \
  "$state" "$(clean "$version")" "$(clean "$kernel")" "$(clean "$android")" \
  "$zygisk" "$zn" "$zn_status" "$lkm" "$lkm_enabled" "$(clean "$lkm_err")" "$susfs_supported" "$susfs_enabled" "$(clean "$susfs")" "$flag" "$skip_hyos" "$auto_safe_mode"
