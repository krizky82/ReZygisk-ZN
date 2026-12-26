#!/usr/bin/env python3
"""Repack a ReZygisk release zip so it also ships the native ZN loader.

usage: build.py <ReZygisk-release.zip> <libzygisk_zn.so> <libzygisk_ptrace.so> <zygiskd> <zn_spoof.ko> <output.zip>

The ZN-capable ptracer and daemon from the zn-handoff branch must replace the
upstream ones, otherwise the monitor never injects the ZN loader or its companion.
No ZNNext module or znnd is bundled.
"""
import hashlib
import json
import subprocess
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OVERLAY = ROOT / "overlay"
REPO_ROOT = ROOT.parent
WEBROOT = ROOT / "webroot"
REBRAND_MARK = b"/data/adb/rezygisk-zn"
DROPPED = re.compile(r"^(misaki\.sig|machikado\.[^/]+|(?:bin|lib)/(?:armeabi-v7a|x86|x86_64)/.*)$")


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).hexdigest().encode()


VERSION_RE = re.compile(rb"v\d+\.\d+\.\d+-(\d+)-([0-9a-z]+)-(?:release|debug)")


def build_version(blobs: dict) -> tuple:
    """The (code, hash, full) every native lib was stamped with; they must all agree."""
    found = {}
    first_match = None
    for name, data in blobs.items():
        m = VERSION_RE.search(data)
        if m:
            found[name] = m.group(0).decode()
            if first_match is None:
                first_match = m
    if len(set(found.values())) > 1:
        sys.exit("native libs carry different build versions (rebuild them together): "
                 + ", ".join(f"{n}={v}" for n, v in sorted(found.items())))
    if not found:
        return None
    missing = sorted(set(blobs) - set(found))
    if missing:
        sys.exit("native libs missing build version stamp: " + ", ".join(missing))
    return first_match.group(1).decode(), first_match.group(2).decode(), first_match.group(0).decode()


def patch_prop(text: str, version=None) -> str:
    out = []
    for line in text.splitlines():
        key = line.split("=", 1)[0]
        if key == "updateJson":
            continue  # an update would silently drop the ZN loader
        if key == "id":
            line = "id=rezygisk-zn"
        elif key == "name":
            line = "name=ReZygisk + ZN"
        elif key == "version":
            if version:
                line = f"version=v1.0.0 ({version[0]}-{version[1]}-{version[2].rsplit('-', 1)[1]}) + ZN"
            else:
                line += " + ZN"
        elif key == "versionCode" and version:
            line = f"versionCode={version[0]}"
        elif key == "author":
            line = "author=krizky, The PerformanC Organization (ReZygisk), VeryBaaad (ZNNext)"
        elif key == "description":
            line = "description=Standalone arm64 Zygisk (pure-Rust daemon) with native Zygisk Next API v4 loader, HyperOS runtime, and kernel stealth. Based on ReZygisk (PerformanC) & ZNNext (VeryBaaad)."
        out.append(line)
    return "\n".join(out) + "\n"


def patch_customize(text: str) -> str:
    # Arm64-only binaries: abort clearly on a non-arm64 device if upstream customize.sh wasn't already arm64-only.
    if 'if [ "$ARCH" != "arm64" ]; then' not in text:
        arch_block = '  ui_print "- Device platform: $ARCH"\nfi\n'
        assert arch_block in text, "customize.sh: architecture check not found"
        text = text.replace(
            arch_block,
            arch_block + '\nif [ "$ARCH" != "arm64" ]; then\n  abort "! This module is arm64 only"\nfi\n',
            1,
        )
    assert "SUPPORTS_32BIT" not in text and "armeabi" not in text, (
        "customize.sh: multi-arch upstream zip is not supported (expected arm64-only customize.sh)"
    )

    # Drop any machikado/misaki extract calls if present.
    text = re.sub(r"^\s*extract \"\$ZIPFILE\" '(?:machikado\.[^']+|misaki\.sig)'.*\n", "", text, flags=re.M)

    svc_extract = "extract \"$ZIPFILE\" 'service.sh'      \"$MODPATH\"\n"
    assert svc_extract in text, "customize.sh: service.sh extraction line not found"
    text = text.replace(
        svc_extract,
        svc_extract + "extract \"$ZIPFILE\" 'action.sh'       \"$MODPATH\"\nchmod 0755 \"$MODPATH/action.sh\"\n",
        1,
    )

    # Inject libzygisk_zn.so and zn_spoof.ko extraction right after libzygisk.so.
    lib_match = re.search(r"^([ \t]*)extract \"\$ZIPFILE\" 'lib/arm64-v8a/libzygisk\.so' \"\$MODPATH/lib64\" true\n", text, re.M)
    assert lib_match, "customize.sh: arm64 libzygisk extraction not found"
    indent = lib_match.group(1)
    lib_line = lib_match.group(0)
    zn_line = f"{indent}extract \"$ZIPFILE\" 'lib/arm64-v8a/libzygisk_zn.so' \"$MODPATH/lib64\" true\n"
    lkm_line = (
        "    extract \"$ZIPFILE\" 'zn_spoof.ko' \"$MODPATH\" true\n"
        "    KREL=$(cat /proc/sys/kernel/osrelease 2>/dev/null || uname -r 2>/dev/null)\n"
        "    LKM_VER=$(grep -ao 'vermagic=[^ ]*' \"$MODPATH/zn_spoof.ko\" 2>/dev/null | head -n 1 | cut -d= -f2-)\n"
        "    if [ -n \"$LKM_VER\" ] && [ -n \"$KREL\" ] && [ \"$LKM_VER\" != \"$KREL\" ]; then\n"
        "      ui_print \"! Warning: zn_spoof.ko vermagic ($LKM_VER) differs from running kernel ($KREL)\"\n"
        "    fi\n"
        "    if [ -r /proc/kallsyms ] && ! grep -qE ' (proc_tgid_io_accounting|proc_tid_io_accounting|do_io_accounting)$' /proc/kallsyms 2>/dev/null; then\n"
        "      ui_print \"! Warning: kernel io accounting symbol not found in kallsyms; zn_spoof.ko may not load\"\n"
        "    fi\n"
        "    if [ -r /proc/kallsyms ] && ! grep -qE ' proc_pid_status$' /proc/kallsyms 2>/dev/null; then\n"
        "      ui_print \"! Warning: proc_pid_status not found in kallsyms; TracerPid hiding will not load\"\n"
        "    fi\n"
    )
    text = text.replace(lib_line, lib_line + zn_line + lkm_line, 1)

    # Webroot scripts run as root from the KSU WebUI. Extract each one through verify.sh's
    # hash-checked extract() instead of a raw unzip that silently ignores the .sha256 files.
    webroot_line = 'unzip -o "$ZIPFILE" "webroot/*" -x "*.sha256" -d "$MODPATH"\n'
    assert webroot_line in text, "customize.sh: webroot extraction line not found"
    verified_webroot = (
        'unzip -o "$ZIPFILE" "webroot/*.sha256" -d "$TMPDIR_FOR_VERIFY" >&2\n'
        'for h in "$TMPDIR_FOR_VERIFY"/webroot/*.sha256; do\n'
        '  [ -f "$h" ] || continue\n'
        '  rel=${h#"$TMPDIR_FOR_VERIFY"/}\n'
        '  extract "$ZIPFILE" "${rel%.sha256}" "$MODPATH"\n'
        'done\n'
    )
    return text.replace(webroot_line, verified_webroot, 1)


def patch_post_fs_data(text: str, ko_sha256: str | None = None) -> str:
    needle = "MODDIR=${0%/*}\n"
    assert needle in text, "post-fs-data.sh: MODDIR line not found"
    overlay = (OVERLAY / "susfs-post-fs-data.sh").read_text()
    if ko_sha256 is not None:
        assert re.fullmatch(r"[0-9a-f]{64}", ko_sha256), "ko pin must be a lowercase SHA-256"
        assert overlay.count("@ZN_KO_SHA256@") == 1, "overlay: .ko pin placeholder missing"
        overlay = overlay.replace("@ZN_KO_SHA256@", ko_sha256)
    text = text.replace(needle, needle + overlay, 1)

    # Snapshot the kernel feature config once, before our first mutation.
    feature_guard = 'if [ -x /data/adb/ksu/bin/ksud ] && [ ! -f "$MODDIR/stealth_disabled" ]'
    assert feature_guard in text, "post-fs-data.sh: KSU feature block not found"
    snapshot = (
        'if [ ! -f "$MODDIR/ksu_feature_config.bak" ] && [ -f /data/adb/ksu/.feature_config ]; then\n'
        '  cp /data/adb/ksu/.feature_config "$MODDIR/ksu_feature_config.bak" 2>/dev/null || true\n'
        'fi\n'
    )
    text = text.replace(feature_guard, snapshot + feature_guard, 1)

    # When stealth is turned off, restore the saved values immediately on next boot.
    marker = "# ---------------------------------------------------------------------------\n"
    assert marker in text, "post-fs-data.sh: overlay end marker not found"
    restore = (OVERLAY / "restore-ksu-features.sh").read_text()
    restore_block = (
        'if [ -f "$MODDIR/stealth_disabled" ] || [ -f "$MODDIR/ksu_features_disabled" ]; then\n'
        + restore
        + 'fi\n'
    )
    text = text.replace(marker, restore_block + marker, 1)

    old_tmp = "export TMP_PATH=/data/adb/rezygisk\n"
    assert old_tmp in text, "post-fs-data.sh: TMP_PATH line not found"
    text = text.replace(old_tmp, "export TMP_PATH=/data/adb/rezygisk-zn\n", 1)
    old_chcon = "  chcon u:object_r:system_file:s0 $1\n"
    text = text.replace(old_chcon, "  chcon u:object_r:system_file:s0 $1 2>/dev/null || true\n")

    # INFO: Bounded monitor respawn supervisor (RULE-035). A crashed monitor
    #       (non-zero exit) is restarted up to 3 times per 60 s; exit code 0
    #       (ctl exit) or a disabled module ends the loop cleanly.
    assert "zygisk-ptrace32" not in text, (
        "post-fs-data.sh: multi-arch upstream zip is not supported (expected arm64-only post-fs-data.sh)"
    )
    supervisor = (
        '# INFO: Bounded monitor respawn supervisor: restart a crashed monitor\n'
        '#       (non-zero exit) at most 3 times in 60 s; exit code 0 (ctl exit)\n'
        '#       or a disabled module stops the loop.\n'
        'zn_monitor_supervise() {\n'
        '  set +e\n'
        '  _zm_bin="$MODDIR/bin/zygisk-ptrace64"\n'
        '  _zm_max=3\n'
        '  _zm_window=60\n'
        '  _zm_count=0\n'
        '  _zm_uptime() { _zu=$(/system/bin/cut -d. -f1 /proc/uptime 2>/dev/null); printf "%s" "${_zu:-0}"; }\n'
        '  _zm_start=$(_zm_uptime)\n'
        '  while [ -x "$_zm_bin" ]; do\n'
        '    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then break; fi\n'
        '    "$_zm_bin" monitor &\n'
        '    _zm_pid=$!\n'
        '    _zm_rc=0\n'
        '    wait "$_zm_pid" || _zm_rc=$?\n'
        '    if [ "$_zm_rc" -eq 0 ]; then break; fi\n'
        '    _zm_now=$(_zm_uptime)\n'
        '    if [ $((_zm_now - _zm_start)) -ge "$_zm_window" ]; then\n'
        '      _zm_count=0\n'
        '      _zm_start=$_zm_now\n'
        '    fi\n'
        '    _zm_count=$((_zm_count + 1))\n'
        '    if [ "$_zm_count" -gt "$_zm_max" ]; then\n'
        '      /system/bin/log -p e -t zygisk-sh "zygisk-ptrace64 monitor crashed $_zm_count times in ${_zm_window}s; not respawning" 2>/dev/null || true\n'
        '      break\n'
        '    fi\n'
        '    /system/bin/sleep 1 2>/dev/null || sleep 1\n'
        '  done\n'
        '}\n'
        'zn_monitor_supervise </dev/null >/dev/null 2>&1 &'
    )
    text, n = re.subn(r"^\./bin/zygisk-ptrace64 monitor &$", supervisor, text, count=1, flags=re.M)
    assert n == 1, "post-fs-data.sh: top-level arm64 monitor launch line not found"
    return text


def patch_service(text: str) -> str:
    needle = "MODDIR=${0%/*}\n"
    assert needle in text, "service.sh: MODDIR line not found"
    text = text.replace(needle, needle + (OVERLAY / "bootguard-service.sh").read_text(), 1)
    return text


def patch_rezygisk_sh(text: str) -> str:
    # Runs from post-fs-data.d under `set -e`: a wrong MODDIR aborts boot-time startup.
    old = "MODDIR=/data/adb/modules/rezygisk\n"
    assert old in text, "rezygisk.sh: MODDIR line not found"
    return text.replace(old, "MODDIR=/data/adb/modules/rezygisk-zn\n", 1)


def patch_uninstall(text: str) -> str:
    old = "export TMP_PATH=/data/adb/rezygisk\n"
    assert old in text, "uninstall.sh: TMP_PATH line not found"
    text = text.replace(old, "export TMP_PATH=/data/adb/rezygisk-zn\n/system/bin/rmmod zn_spoof 2>/dev/null || true\n", 1)
    restore = (OVERLAY / "restore-ksu-features.sh").read_text()
    assert "exit 0" in text, "uninstall.sh: exit 0 line not found"
    return text.replace("exit 0", "MODDIR=/data/adb/modules/rezygisk-zn\n" + restore + "exit 0", 1)


PATCHERS = {
    "rezygisk.sh": patch_rezygisk_sh,
    "uninstall.sh": patch_uninstall,
    "module.prop": patch_prop,
    "customize.sh": patch_customize,
    "post-fs-data.sh": patch_post_fs_data,
    "service.sh": patch_service,
}


def is_aarch64_elf(data: bytes, expected_type: int | None = None) -> bool:
    return (
        len(data) >= 20
        and data[:6] == b"\x7fELF\x02\x01"
        and (expected_type is None or int.from_bytes(data[16:18], "little") == expected_type)
        and int.from_bytes(data[18:20], "little") == 183
    )


STALE_PATH = re.compile(rb"/data/adb/(?:modules(?:_update)?/)?rezygisk(?![-\w])")


def check_packed(written: dict) -> None:
    """Fail the build if any packed file still carries the pre-rebrand module path or an
    unsubstituted pin placeholder (a single definition of the module id: Q-rebrand)."""
    for name, data in written.items():
        if name.endswith(".sha256"):
            continue
        m = STALE_PATH.search(data)
        if m:
            sys.exit(f"{name}: stale pre-rebrand path {m.group(0).decode()!r} (stale build?)")
        if b"@ZN_KO_SHA256@" in data:
            sys.exit(f"{name}: unsubstituted .ko pin placeholder")


def _git_head(repo: Path) -> str:
    try:
        sha_ = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return sha_ + ("+dirty" if dirty else "")


def write_manifest(out_path: str, written: dict, lkm_bytes: bytes) -> None:
    m = re.search(rb"vermagic=([^\x00\n]+)", lkm_bytes)
    manifest = {
        "git": {"outer": _git_head(REPO_ROOT), "ReZygisk": _git_head(REPO_ROOT / "ReZygisk")},
        "kernel_vermagic": m.group(1).decode(errors="replace") if m else None,
        "files": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(written.items()) if not n.endswith(("/", ".sha256"))},
    }
    Path(out_path + ".manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def load_elf(path: str, label: str, *, require_rebrand: bool = False, expected_type=None) -> bytes:
    data = Path(path).read_bytes()
    if not is_aarch64_elf(data, expected_type=expected_type):
        sys.exit(f"{label} must be an aarch64 ELF")
    if require_rebrand and REBRAND_MARK not in data:
        sys.exit(f"{label} does not use the rezygisk-zn path (stale build?)")
    return data


def main(rz_path: str, loader_path: str, ptracer_path: str, daemon_path: str, lkm_path: str, out_path: str) -> None:
    loader_bytes = load_elf(loader_path, "libzygisk_zn.so")
    ptracer_bytes = load_elf(ptracer_path, "libzygisk_ptrace.so", require_rebrand=True)
    daemon_bytes = load_elf(daemon_path, "zygiskd", require_rebrand=True)

    lkm_bytes = Path(lkm_path).read_bytes()
    if not is_aarch64_elf(lkm_bytes, expected_type=1) or b"vermagic=" not in lkm_bytes:
        sys.exit("zn_spoof.ko must be an aarch64 relocatable kernel module (ET_REL with vermagic)")

    zygisk_so = os.environ.get("ZYGISK_SO_ARM64")
    zb = load_elf(zygisk_so, "ZYGISK_SO_ARM64", require_rebrand=True) if zygisk_so else None

    version_blobs = {
        "libzygisk_zn.so": loader_bytes,
        "libzygisk_ptrace.so": ptracer_bytes,
        "zygiskd": daemon_bytes,
    }
    if zb is not None:
        version_blobs["libzygisk.so"] = zb
    version = build_version(version_blobs)
    if version:
        raw_head = _git_head(REPO_ROOT / "ReZygisk")
        head = raw_head.split("+", 1)[0][:7]
        stamp_hash = version[1]
        if head != "unknown" and not head.startswith(stamp_hash[:7]) and not stamp_hash.startswith(head):
            print(f"WARNING: binaries are stamped {stamp_hash} but ReZygisk HEAD is {raw_head}: "
                  "they were not built from the current commit (stale BUILD_DIR?)", file=sys.stderr)
        elif raw_head.endswith("+dirty"):
            print(f"WARNING: ReZygisk working tree has uncommitted changes ({raw_head}); "
                  "ensure binaries were rebuilt after editing", file=sys.stderr)

    tmp_out = f"{out_path}.tmp"
    try:
        with zipfile.ZipFile(rz_path) as rz, zipfile.ZipFile(tmp_out, "w", zipfile.ZIP_DEFLATED) as out:
            entries = {i.filename: i for i in rz.infolist()}
            assert entries.get("module.prop") and b"id=rezygisk" in rz.read("module.prop"), "not a ReZygisk release"

            written = {}
            patched = set()
            for name, info in entries.items():
                base = name[:-7] if name.endswith(".sha256") else name
                if base.startswith("webroot/"):
                    continue
                if DROPPED.match(base) or (name.endswith(".sha256") and base in PATCHERS):
                    continue

                data = rz.read(name)
                if name in PATCHERS:
                    text = data.decode()
                    if name == "module.prop":
                        data = patch_prop(text, version).encode()
                    elif name == "post-fs-data.sh":
                        data = patch_post_fs_data(text, hashlib.sha256(lkm_bytes).hexdigest()).encode()
                    else:
                        data = PATCHERS[name](text).encode()
                    written[name + ".sha256"] = sha(data)
                    patched.add(name)
                written[name] = data

            missing_patchers = sorted(set(PATCHERS) - patched)
            assert not missing_patchers, f"ReZygisk release missing expected file(s): {', '.join(missing_patchers)}"

            loader_name = "lib/arm64-v8a/libzygisk_zn.so"
            written[loader_name] = loader_bytes
            written[loader_name + ".sha256"] = sha(loader_bytes)

            ptracer_name = "lib/arm64-v8a/libzygisk_ptrace.so"
            assert ptracer_name in entries, "ReZygisk release has no arm64 ptracer"
            written[ptracer_name] = ptracer_bytes
            written[ptracer_name + ".sha256"] = sha(ptracer_bytes)

            # The upstream release's arm64 libzygisk.so hardcodes /data/adb/rezygisk, but
            # our daemon/ptracer/loader use the rebranded /data/adb/rezygisk-zn. Zygote must
            # run OUR rebuilt libzygisk.so or it talks to a stale socket (EACCES).
            if zb is not None:
                written["lib/arm64-v8a/libzygisk.so"] = zb
                written["lib/arm64-v8a/libzygisk.so.sha256"] = sha(zb)
            elif REBRAND_MARK not in rz.read("lib/arm64-v8a/libzygisk.so"):
                sys.exit("the release's libzygisk.so hardcodes /data/adb/rezygisk (zygote would hit a stale "
                         "socket): set ZYGISK_SO_ARM64 to your rebuilt arm64 libzygisk.so")

            daemon_name = "bin/arm64-v8a/zygiskd"
            assert daemon_name in entries, "ReZygisk release has no arm64 zygiskd"
            written[daemon_name] = daemon_bytes
            written[daemon_name + ".sha256"] = sha(daemon_bytes)

            lkm_name = "zn_spoof.ko"
            written[lkm_name] = lkm_bytes
            written[lkm_name + ".sha256"] = sha(lkm_bytes)

            action_bytes = (OVERLAY / "action.sh").read_bytes()
            written["action.sh"] = action_bytes
            written["action.sh.sha256"] = sha(action_bytes)

            written["webroot/"] = b""
            for source in sorted(WEBROOT.rglob("*")):
                if source.is_dir() or source.name.endswith(".sha256"):
                    continue
                rel = source.relative_to(WEBROOT).as_posix()
                name = f"webroot/{rel}"
                data = source.read_bytes() if source.is_file() else b""
                written[name] = data
                written[name + ".sha256"] = sha(data)

            check_packed(written)

            for name, data in written.items():
                info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                info.create_system = 3
                if name.endswith("/"):
                    info.external_attr = (0o40775 << 16) | 0x10
                else:
                    src = entries.get(name)
                    if src:
                        info.external_attr = src.external_attr
                    elif name == "action.sh":
                        info.external_attr = (0o100755 << 16)
                    else:
                        info.external_attr = (0o100644 << 16)
                info.compress_type = zipfile.ZIP_STORED if name.endswith((".zip", "/")) else zipfile.ZIP_DEFLATED
                out.writestr(info, data)
        os.replace(tmp_out, out_path)
        write_manifest(out_path, written, lkm_bytes)
    except BaseException:
        if os.path.exists(tmp_out):
            os.unlink(tmp_out)
        raise

    print(f"wrote {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(*sys.argv[1:])
