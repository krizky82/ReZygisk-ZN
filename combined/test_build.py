import hashlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

BUILD = Path(__file__).resolve().parent / "build.py"


def sha(data):
    return hashlib.sha256(data).hexdigest().encode()


def fake_elf(machine=183, e_type=3):
    ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    return ident + struct.pack("<H", e_type) + struct.pack("<H", machine) + b"\x00" * 4


def make_rz(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            if data is None:
                continue
            z.writestr(name, data)


class BuildNativeOnlyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.rz = self.root / "rezygisk.zip"
        self.loader = self.root / "libzygisk_zn.so"
        self.ptracer = self.root / "libzygisk_ptrace.so"
        self.daemon = self.root / "zygiskd"
        self.lkm = self.root / "zn_spoof.ko"
        self.out = self.root / "out.zip"
        self.loader_bytes = fake_elf()
        self.loader.write_bytes(self.loader_bytes)
        self.ptracer_bytes = fake_elf() + b"ZN-PTRACER/data/adb/rezygisk-zn"
        self.ptracer.write_bytes(self.ptracer_bytes)
        self.daemon_bytes = fake_elf() + b"ZN-DAEMON/data/adb/rezygisk-zn"
        self.daemon.write_bytes(self.daemon_bytes)
        self.lkm_bytes = fake_elf(e_type=1) + b"ZN-LKM\x00vermagic=6.12.0 SMP preempt "
        self.lkm.write_bytes(self.lkm_bytes)

        prop = (
            "id=rezygisk\n"
            "name=ReZygisk\n"
            "version=v1.0.0\n"
            "versionCode=515\n"
            "author=The PerformanC Organization\n"
            "updateJson=https://example.invalid/update.json\n"
            "description=original\n"
        )
        self.entries = {
            "module.prop": prop.encode(),
            "module.prop.sha256": sha(prop.encode()),
            "customize.sh": (
                b'#!/system/bin/sh\nui_print "old"\n'
                b'    extract "$ZIPFILE" \'lib/arm64-v8a/libzygisk.so\' "$MODPATH/lib64" true\n'
                b'    extract "$ZIPFILE" \'machikado.arm64\' "$MODPATH" true\n'
            ),
            "post-fs-data.sh": b'MODDIR=${0%/*}\nexport TMP_PATH=/data/adb/rezygisk\n  chcon u:object_r:system_file:s0 $1\nexit 0\n',
            "service.sh": b'MODDIR=${0%/*}\nexit 0\n',
            "uninstall.sh": b"set -e\nexport TMP_PATH=/data/adb/rezygisk\nrm -rf \"$TMP_PATH\"\n",
            "rezygisk.sh": b"set -e\nMODDIR=/data/adb/modules/rezygisk\ncp \"$MODDIR/module.prop.bak\" \"$MODDIR/module.prop\"\n",
            "lib/arm64-v8a/libzygisk.so": fake_elf(),
            "lib/arm64-v8a/libzygisk_ptrace.so": fake_elf(),
            "bin/arm64-v8a/zygiskd": fake_elf(),
            "webroot/js/pages/home/index.html": b"old ui",
            "webroot/js/pages/home/index.html.sha256": sha(b"old ui"),
            "machikado.test": b"drop me",
            "misaki.sig": b"drop me too",
        }
        make_rz(self.rz, self.entries)

    def tearDown(self):
        self.tmp.cleanup()

    def run_build(self, with_zygisk_so=True):
        import os
        env = dict(os.environ)
        env.pop("ZYGISK_SO_ARM64", None)
        if with_zygisk_so:
            zso = self.root / "libzygisk.so"
            zso.write_bytes(fake_elf() + b"/data/adb/rezygisk-zn")
            env["ZYGISK_SO_ARM64"] = str(zso)
        return subprocess.run(
            [sys.executable, "-I", str(BUILD), str(self.rz), str(self.loader), str(self.ptracer), str(self.daemon), str(self.lkm), str(self.out)],
            capture_output=True, env=env,
        )

    def test_stale_libzygisk_is_rejected(self):
        result = self.run_build(with_zygisk_so=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ZYGISK_SO_ARM64", result.stderr.decode())

    def test_native_only_zip(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr.decode())

        with zipfile.ZipFile(self.out) as z:
            names = set(z.namelist())

            self.assertIn("lib/arm64-v8a/libzygisk_zn.so", names)
            self.assertEqual(z.read("lib/arm64-v8a/libzygisk_zn.so"), self.loader_bytes)
            self.assertEqual(
                z.read("lib/arm64-v8a/libzygisk_zn.so.sha256"),
                sha(self.loader_bytes),
            )
            self.assertEqual(z.read("lib/arm64-v8a/libzygisk_ptrace.so"), self.ptracer_bytes)
            self.assertEqual(
                z.read("lib/arm64-v8a/libzygisk_ptrace.so.sha256"),
                sha(self.ptracer_bytes),
            )
            self.assertEqual(z.read("bin/arm64-v8a/zygiskd"), self.daemon_bytes)
            self.assertEqual(z.read("bin/arm64-v8a/zygiskd.sha256"), sha(self.daemon_bytes))
            self.assertEqual(z.read("zn_spoof.ko"), self.lkm_bytes)
            self.assertEqual(z.read("zn_spoof.ko.sha256"), sha(self.lkm_bytes))

            leftovers = [n for n in names if "znnext" in n.lower() or "shim" in n.lower()]
            self.assertEqual(leftovers, [])

            self.assertNotIn("machikado.test", names)
            self.assertNotIn("misaki.sig", names)

            prop = z.read("module.prop").decode()
            self.assertIn("name=ReZygisk + ZN", prop)
            self.assertIn("author=krizky, The PerformanC Organization (ReZygisk), VeryBaaad (ZNNext)", prop)
            self.assertNotIn("updateJson", prop)
            self.assertIn("native Zygisk Next API v4 loader", prop)
            self.assertIn("ReZygisk (PerformanC)", prop)
            self.assertIn("ZNNext (VeryBaaad)", prop)

            for name in names:
                if name.endswith(".sha256"):
                    base = name[: -len(".sha256")]
                    self.assertEqual(z.read(name), sha(z.read(base)), name)

            for name in ("customize.sh", "post-fs-data.sh", "uninstall.sh"):
                self.assertNotIn(b"start_znnext", z.read(name))

            customize = z.read("customize.sh")
            self.assertNotIn(b"machikado", customize)
            self.assertNotIn(b"misaki", customize)
            self.assertIn(
                b'extract "$ZIPFILE" \'lib/arm64-v8a/libzygisk_zn.so\' "$MODPATH/lib64" true',
                customize,
            )
            self.assertIn(b'extract "$ZIPFILE" \'zn_spoof.ko\' "$MODPATH" true', customize)

            fs_data = z.read("post-fs-data.sh")
            self.assertIn(b"add_sus_map", fs_data)
            self.assertIn(b"add_sus_path", fs_data)
            self.assertIn(b"feature set selinux_hide 1", fs_data)
            self.assertIn(b"zn_spoof.ko", fs_data)
            self.assertIn('[ ! -f "$MODDIR/stealth_disabled" ]', fs_data.decode())

            self.assertIn("id=rezygisk-zn", z.read("module.prop").decode())
            self.assertIn("TMP_PATH=/data/adb/rezygisk-zn", z.read("post-fs-data.sh").decode())
            self.assertIn("sys.boot_completed", z.read("service.sh").decode())
            self.assertIn("MODDIR=/data/adb/modules/rezygisk-zn\n", z.read("rezygisk.sh").decode())
            self.assertIn("TMP_PATH=/data/adb/rezygisk-zn\n", z.read("uninstall.sh").decode())
            self.assertIn("webroot/index.html", names)
            self.assertIn("webroot/app.js", names)
            self.assertIn("webroot/styles.css", names)
            self.assertIn("webroot/zn_status.sh", names)
            self.assertIn("webroot/zn_diag.sh", names)
            self.assertIn("webroot/zn_logs.sh", names)
            self.assertNotIn("webroot/js/pages/home/index.html", names)
            for entry in ("webroot/index.html", "webroot/app.js", "webroot/styles.css", "webroot/zn_status.sh"):
                self.assertEqual(z.read(entry + ".sha256"), sha(z.read(entry)), entry)

            status = z.read("webroot/zn_status.sh").decode()
            self.assertIn("stealth_disabled", status)
            self.assertIn("lkm_enabled", status)
            self.assertIn("susfs_supported", status)
            self.assertIn("ksu_susfs", status)
            self.assertIn('"lkm":%s', status)
            self.assertIn('"susfs_supported":%s', status)
            app = z.read("webroot/app.js").decode()
            self.assertIn("lkm_enabled: 1", app)
            self.assertIn("susfs_supported: 1", app)
            self.assertIn("lkm-toggle", app)
            self.assertIn("stealth_disabled", app)
            self.assertIn("rmmod zn_spoof", app)
            self.assertIn("ksud insmod", app)
            self.assertIn('data?.susfs === "tool unavailable"', app)
            self.assertIn('const stealthCard = card("Stealth Module")', app)
            self.assertIn("LKM based stealth module", app)
            self.assertIn("SUSFS module hiding", app)
            self.assertIn("susfs-toggle", app)
            self.assertNotIn('znCard.append(lkmToggle)', app)
            self.assertIn("function card(title, subtitle)", app)
            css = z.read("webroot/styles.css").decode()
            self.assertIn(".card .card-sub", css)

    def run_status_feed(self, ksud_text, susfs_text, with_tools=True):
        import json
        import os
        import shutil

        raw = (BUILD.parent / "webroot/zn_status.sh").read_text()
        raw = raw.replace("/system/bin/", str(Path(shutil.which("head")).parent) + "/")
        script = self.root / "zn_status.sh"
        script.write_text(raw)
        tools = self.root / "tools"
        tools.mkdir(exist_ok=True)
        env = dict(os.environ)
        for name, text in (("ksud", ksud_text), ("ksu_susfs", susfs_text)):
            path = tools / name
            if with_tools:
                path.write_text("#!/bin/sh\nprintf '%s\\n' '%s'\n" % ("%s", text.replace("'", "")))
                path.chmod(0o755)
            else:
                path.unlink(missing_ok=True)
            env[name.upper()] = str(path)
        result = subprocess.run(["sh", str(script)], capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout)

    def test_susfs_status_states(self):
        data = self.run_status_feed("SUSFS operation not supported", "SUSFS operation not supported")
        self.assertEqual(data["susfs_supported"], 0)
        self.assertEqual(data["susfs"], "unsupported")

        data = self.run_status_feed("", "", with_tools=False)
        self.assertEqual(data["susfs_supported"], 0)
        self.assertEqual(data["susfs"], "tool unavailable")

        data = self.run_status_feed("v2.4.0", "v2.4.0")
        self.assertEqual(data["susfs_supported"], 1)
        self.assertEqual(data["susfs"], "v2.4.0")

    def test_rejects_non_aarch64_loader(self):
        bad = self.root / "bad.so"
        bad.write_bytes(fake_elf(machine=62))
        result = subprocess.run(
            [sys.executable, "-I", str(BUILD), str(self.rz), str(bad), str(self.ptracer), str(self.daemon), str(self.lkm), str(self.out)],
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)


    def test_rule024_lib_token_wiring(self):
        root = Path(__file__).resolve().parent.parent
        abi = (root / "ReZygisk/loader/src/include/zn_loader_abi.h").read_text()
        inj = (root / "ReZygisk/loader/src/ptracer/inject_zn.c").read_text()
        self.assertRegex(abi, r"#define\s+ZN_PLAN_VERSION\s+2u\b")
        self.assertIn("lib_rel[ZN_LIB_REL_MAX]", abi)
        self.assertIn("lib_rel[ZN_LIB_REL_MAX]", inj)
        self.assertIn("modules[i].lib_rel", inj)
        loader = (root / "ReZygisk/loader/src/injector/zn_loader.c").read_text()
        dc = (root / "ReZygisk/loader/src/common/daemon.c").read_text()
        dh = (root / "ReZygisk/loader/src/include/daemon.h").read_text()
        self.assertIn("rezygiskd_start_zn_companion(slot->id, slot->lib_fd, slot->lib_rel)", loader)
        self.assertIn("rezygiskd_start_zn_companion(const char *id, int lib_fd, const char *lib_rel)", dh)
        self.assertIn("write_string(fd, lib_rel ? lib_rel", dc)
        rs = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()
        self.assertIn("fn open_verified_zn_lib_exact(", rs)
        self.assertIn("read_string(client, &mut lib_rel", rs)
        self.assertIn("open_verified_zn_lib_exact(", rs)


    def test_modernize_patch_hardening(self):
        root = Path(__file__).resolve().parent.parent
        dh = (root / "ReZygisk/loader/src/include/daemon.h").read_text()
        zt_c = (root / "ReZygisk/loader/src/ptracer/zn_target.c").read_text()
        zt_h = (root / "ReZygisk/loader/src/ptracer/zn_target.h").read_text()
        inj = (root / "ReZygisk/loader/src/ptracer/inject_zn.c").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()
        zh = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()

        self.assertIn("ZygoteInjected = 0,", dh)
        self.assertIn("ReportZnStatus = 13", dh)

        self.assertIn("bool zn_lib_path_ok(const char *rel)", zt_c)
        self.assertIn("bool zn_lib_path_ok(const char *rel)", zt_h)
        self.assertIn("if (!zn_lib_path_ok(lib_rel))", inj)
        self.assertNotIn("if (lib_rel[0] == '/')", inj)

        self.assertIn("fn valid_mns_pid(pid: u32) -> bool", dm)
        self.assertIn("0u32.to_ne_bytes()", dm)

        self.assertIn("fn decide_connect(", zh)
        self.assertIn("write_all(client, &[0])", zh)


if __name__ == "__main__":
    unittest.main()
