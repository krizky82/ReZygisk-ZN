#!/usr/bin/env python3
"""Repack a ReZygisk release zip so it also ships the native ZN loader.

usage: build.py <ReZygisk-release.zip> <libzygisk_zn.so> <libzygisk_ptrace.so> <zygiskd> <zn_spoof.ko> <output.zip>

The ZN-capable ptracer and daemon from the zn-handoff branch must replace the
upstream ones, otherwise the monitor never injects the ZN loader or its companion.
No ZNNext module or znnd is bundled.
"""
import hashlib
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OVERLAY = ROOT / "overlay"
WEBROOT = ROOT / "webroot"
REBRAND_MARK = b"/data/adb/rezygisk-zn"
DROPPED = re.compile(r"^(misaki\.sig|machikado\.[^/]+|(?:bin|lib)/(?:armeabi-v7a|x86|x86_64)/.*)$")


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).hexdigest().encode()


VERSION_RE = re.compile(rb"v\d+\.\d+\.\d+-(\d+)-([0-9a-z]+)-(?:release|debug)")


def build_version(blobs: dict) -> tuple:
    """The (code, hash) every native lib was stamped with; they must all agree."""
    found = {}
    for name, data in blobs.items():
        m = VERSION_RE.search(data)
        if m:
            found[name] = m.group(0).decode()
    if len(set(found.values())) > 1:
        sys.exit("native libs carry different build versions (rebuild them together): "
                 + ", ".join(f"{n}={v}" for n, v in sorted(found.items())))
    if not found:
        return None
    m = VERSION_RE.search(next(iter(found.values())).encode())
    return m.group(1).decode(), m.group(2).decode(), m.group(0).decode()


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
    # Arm64-only binaries: abort clearly on a 32-bit-only device instead of a dead install.
    arch_block = '  ui_print "- Device platform: $ARCH"\nfi\n'
    assert arch_block in text, "customize.sh: architecture check not found"
    text = text.replace(
        arch_block,
        arch_block + '\nif [ "$ARCH" != "arm64" ]; then\n  abort "! This module is arm64 only"\nfi\n',
        1,
    )

    # The machikado/misaki files are dropped, so their extract calls must go too.
    text = re.sub(r"^\s*extract \"\$ZIPFILE\" '(?:machikado\.[^']+|misaki\.sig)'.*\n", "", text, flags=re.M)
    # Arm64-only build: skip 32-bit binary extraction even on 32-bit-capable devices.
    text = text.replace("SUPPORTS_32BIT=true\n", "SUPPORTS_32BIT=false\n")

    # upstream puts 64-bit libs in lib64/ and only extracts known files.
    lib_line = "    extract \"$ZIPFILE\" 'lib/arm64-v8a/libzygisk.so' \"$MODPATH/lib64\" true\n"
    assert lib_line in text, "customize.sh: arm64 libzygisk extraction not found"
    zn_line = "    extract \"$ZIPFILE\" 'lib/arm64-v8a/libzygisk_zn.so' \"$MODPATH/lib64\" true\n"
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


def patch_post_fs_data(text: str) -> str:
    needle = "MODDIR=${0%/*}\n"
    assert needle in text, "post-fs-data.sh: MODDIR line not found"
    text = text.replace(needle, needle + (OVERLAY / "susfs-post-fs-data.sh").read_text(), 1)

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
    return text.replace(old_chcon, "  chcon u:object_r:system_file:s0 $1 2>/dev/null || true\n")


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


def main(rz_path: str, loader_path: str, ptracer_path: str, daemon_path: str, lkm_path: str, out_path: str) -> None:
    loader_bytes = Path(loader_path).read_bytes()
    if not is_aarch64_elf(loader_bytes):
        sys.exit("libzygisk_zn.so must be an aarch64 ELF")

    ptracer_bytes = Path(ptracer_path).read_bytes()
    if not is_aarch64_elf(ptracer_bytes):
        sys.exit("libzygisk_ptrace.so must be an aarch64 ELF")

    daemon_bytes = Path(daemon_path).read_bytes()
    if not is_aarch64_elf(daemon_bytes):
        sys.exit("zygiskd must be an aarch64 ELF")

    # A stale binary built before the rebrand talks to the wrong socket dir and can bring back
    # the boot hang, so insist on the rebranded paths.
    if REBRAND_MARK not in ptracer_bytes:
        sys.exit("libzygisk_ptrace.so does not use the rezygisk-zn path (stale build?)")
    if REBRAND_MARK not in daemon_bytes:
        sys.exit("zygiskd does not use the rezygisk-zn path (stale build?)")

    lkm_bytes = Path(lkm_path).read_bytes()
    if not is_aarch64_elf(lkm_bytes, expected_type=1) or b"vermagic=" not in lkm_bytes:
        sys.exit("zn_spoof.ko must be an aarch64 relocatable kernel module (ET_REL with vermagic)")

    # ZYGISK_SO_ARM64 is resolved before the version check so every shipped native
    # binary can be stamped-verified, not just the two ZN libraries (P-08).
    zygisk_so = os.environ.get("ZYGISK_SO_ARM64")
    zb = None
    if zygisk_so:
        zb = Path(zygisk_so).read_bytes()
        if not is_aarch64_elf(zb):
            sys.exit("ZYGISK_SO_ARM64 must be an aarch64 ELF")
        if REBRAND_MARK not in zb:
            sys.exit("ZYGISK_SO_ARM64 does not use the rezygisk-zn path")

    version_blobs = {
        "libzygisk_zn.so": loader_bytes,
        "libzygisk_ptrace.so": ptracer_bytes,
        "zygiskd": daemon_bytes,
    }
    if zb is not None:
        version_blobs["libzygisk.so"] = zb
    version = build_version(version_blobs)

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
                    data = (patch_prop(text, version) if name == "module.prop" else PATCHERS[name](text)).encode()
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

            written["webroot/"] = b""
            for source in sorted(WEBROOT.rglob("*")):
                if source.is_dir() or source.name.endswith(".sha256"):
                    continue
                rel = source.relative_to(WEBROOT).as_posix()
                name = f"webroot/{rel}"
                data = source.read_bytes() if source.is_file() else b""
                written[name] = data
                written[name + ".sha256"] = sha(data)

            for name, data in written.items():
                info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                info.create_system = 3
                if name.endswith("/"):
                    info.external_attr = (0o40775 << 16) | 0x10
                else:
                    src = entries.get(name)
                    info.external_attr = src.external_attr if src else (0o100644 << 16)
                info.compress_type = zipfile.ZIP_STORED if name.endswith((".zip", "/")) else zipfile.ZIP_DEFLATED
                out.writestr(info, data)
        os.replace(tmp_out, out_path)
    except BaseException:
        if os.path.exists(tmp_out):
            os.unlink(tmp_out)
        raise

    print(f"wrote {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(*sys.argv[1:])
