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
                b'  ui_print "- Device platform: $ARCH"\nfi\n'
                b'    extract "$ZIPFILE" \'lib/arm64-v8a/libzygisk.so\' "$MODPATH/lib64" true\n'
                b'    extract "$ZIPFILE" \'machikado.arm64\' "$MODPATH" true\n'
                b'unzip -o "$ZIPFILE" "webroot/*" -x "*.sha256" -d "$MODPATH"\n'
            ),
            "post-fs-data.sh": b'MODDIR=${0%/*}\nexport TMP_PATH=/data/adb/rezygisk\n  chcon u:object_r:system_file:s0 $1\nexit 0\n',
            "service.sh": b'MODDIR=${0%/*}\nexit 0\n',
            "uninstall.sh": b"set -e\nexport TMP_PATH=/data/adb/rezygisk\nrm -rf \"$TMP_PATH\"\nexit 0\n",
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
            self.assertIn(b'webroot/*.sha256', customize)
            self.assertIn(b'extract "$ZIPFILE" "${rel%.sha256}" "$MODPATH"', customize)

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


    def test_post_modernization_fixes(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        mon = (root / "ReZygisk/loader/src/ptracer/monitor.c").read_text()
        zh = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()
        app = (root / "combined/webroot/app.js").read_text()
        bld = (root / "combined/build.py").read_text()
        readme = (root / "combined/README.md").read_text()

        self.assertEqual(mon.count("HANDOFF_STOP_TIMEOUT_MS, false"), 0)
        zidx = mon.index("if (tracer == NULL && zn_has_target(program))")
        self.assertIn("ensure_daemon_created();", mon[zidx:zidx + 400])

        self.assertIn("len as usize >= std::mem::size_of::<Cred>()", zh)

        self.assertIn("data = null;", app)
        self.assertIn("Status unavailable", app)
        self.assertIn("const ok = await loadData();\n        await loadDiag();", app)

        self.assertIn('webroot/*.sha256', bld)
        self.assertIn("/proc/sys/kernel/osrelease", bld)
        self.assertNotIn("zn_handoff.c", readme)


    def test_performance_refactor(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        lib = (root / "ReZygisk/zygiskd-rs/src/lib.rs").read_text()
        reg = (root / "ReZygisk/zygiskd-rs/src/registry.rs").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()
        diag = (root / "ReZygisk/zygiskd-rs/src/diag.rs").read_text()

        self.assertIn("pub fn register_snapshot(", reg)
        self.assertIn("register_snapshot", lib)
        self.assertIn("r.clone()", lib)
        self.assertEqual(dm.count("save_mns_fd(pid as i32"), 1)
        self.assertIn("let json = format_zn_statuses(snapshot);", diag)
        self.assertIn("fs::write(&tmp, json)", diag)


    def test_stability_batch(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        inj = (root / "ReZygisk/loader/src/ptracer/inject_zn.c").read_text()
        ih_c = (root / "ReZygisk/loader/src/injector/inline_hook.c").read_text()
        ih_h = (root / "ReZygisk/loader/src/injector/inline_hook.h").read_text()
        zl = (root / "ReZygisk/loader/src/injector/zn_loader.c").read_text()
        lkm = (root / "stealth-lkm/zn_spoof.c").read_text()

        self.assertIn("static bool set_regs_retry(int pid, struct user_regs_struct *regs)", inj)
        self.assertIn("if (!set_regs_retry(pid, &backup))", inj)
        self.assertIn("g_ih_lock_owner", ih_c)
        self.assertIn("void ih_release_stale_locks(void)", ih_h)
        self.assertIn("g_comp_lock_owner", zl)
        self.assertIn("ih_release_stale_locks();", zl)
        self.assertIn("exec_handed_out", lkm)


    def test_stealth_correctness_batch(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        lkm = (root / "stealth-lkm/zn_spoof.c").read_text()
        h_c = (root / "ReZygisk/loader/src/injector/hyos_runtime.c").read_text()
        h_h = (root / "ReZygisk/loader/src/injector/hyos_runtime.h").read_text()
        zl = (root / "ReZygisk/loader/src/injector/zn_loader.c").read_text()
        dc = (root / "ReZygisk/loader/src/common/daemon.c").read_text()
        zh = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()

        self.assertIn("io_registered", lkm)
        self.assertIn("if (io_registered == 0)", lkm)
        self.assertIn("bool zn_hyos_in_child(void)", h_h)
        self.assertIn("bool zn_hyos_in_child(void)", h_c)
        self.assertIn("zn_hyos_in_child()", zl)
        self.assertNotIn("if (getuid() >= 10000)", zl)
        self.assertIn(".tv_sec = 14", dc)
        self.assertIn("connect_abstract(name.as_bytes(), 1,", zh)
        self.assertIn("write_uint8_t(fd, 1)", dc)
        self.assertIn("version mismatch", zh)


    def test_performance_batch2(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        zl = (root / "ReZygisk/loader/src/injector/zn_loader.c").read_text()
        cp = (root / "ReZygisk/zygiskd-rs/src/companions.rs").read_text()
        zh = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()
        diag = (root / "ReZygisk/zygiskd-rs/src/diag.rs").read_text()

        self.assertIn("g_maps_cache", zl)
        self.assertIn("maps_cache_refresh_locked", zl)
        self.assertIn("pub fn prepare_respawn(", cp)
        self.assertIn("prepare_respawn", zh)
        self.assertNotIn("try_respawn", zh)
        self.assertIn("let start_gen = {", dm)
        self.assertIn("ZN_STATUS_DIRTY", diag)


    def test_hygiene_batch(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        elf = (root / "ReZygisk/loader/src/common/elf_util.c").read_text()
        sock = (root / "ReZygisk/loader/src/common/socket_utils.c").read_text()
        hy = (root / "ReZygisk/loader/src/injector/hyos_runtime.c").read_text()
        bld = (root / "combined/build.py").read_text()

        self.assertIn("sh_link < img->header->e_shnum", elf)
        self.assertIn("gnu_shift2_ % 32", elf)
        self.assertIn("close(received_fd)", sock)
        self.assertIn("CLOCK_MONOTONIC", sock)
        self.assertIn("st == 2", hy[hy.index("broker_sweep"):hy.index("broker_sweep") + 900])
        self.assertIn('if [ "$ARCH" != "arm64" ]', bld)


    def test_behavior_batch(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        bld = (root / "combined/build.py").read_text()
        reg = (root / "ReZygisk/zygiskd-rs/src/registry.rs").read_text()
        lib = (root / "ReZygisk/zygiskd-rs/src/lib.rs").read_text()
        zh = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()
        restore = (root / "combined/overlay/restore-ksu-features.sh")

        self.assertTrue(restore.exists())
        self.assertIn("ksu_feature_config.bak", bld)
        self.assertIn("restore-ksu-features.sh", bld)
        self.assertIn("id: String", reg)
        self.assertIn("register_target(pid: i32, id: String)", lib)
        self.assertIn("register(pid as i32, id)", zh)
        self.assertIn("target_has_id(pid: i32, id: &str) -> bool", lib)
        self.assertIn("crate::target_has_id(cred.pid", zh)
        self.assertNotIn("MnsCacheEntry", dm)
        self.assertIn("Mutex<MnsCache>", dm)


    def test_ctime_and_mns_reverted(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        lkm = (root / "stealth-lkm/zn_spoof.c").read_text()
        bld = (root / "combined/build.py").read_text()
        hook = (root / "ReZygisk/loader/src/injector/hook.c").read_text()
        start = hook.index("static void rz_nativeForkAndSpecialize_pre")
        block = hook[start:hook.index("static void rz_nativeForkAndSpecialize_post", start)]

        self.assertNotIn("uid_in_mns_list", hook)
        self.assertNotIn("update_mnt_ns(Clean, true)", hook)
        self.assertNotIn("is_child_zygote", block)
        self.assertNotIn("generic_fillattr", lkm)
        self.assertNotIn("ns_get_path", lkm)
        self.assertNotIn("proc_ns_instantiate", lkm)
        self.assertNotIn("spoof_offset", lkm)
        self.assertNotIn("zn_spoof_ctl", lkm)
        self.assertNotIn("mns-uids.sh", bld)
        self.assertNotIn("ctime-set-time.sh", bld)


    def test_phase3_failure_paths(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        mon = (root / "ReZygisk/loader/src/ptracer/monitor.c").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()
        main_c = (root / "ReZygisk/loader/src/ptracer/main.c").read_text()

        self.assertIn("#define MAX_RETRY_COUNT 4", mon)
        self.assertIn("if (!monitor_events_init())", mon)
        self.assertGreaterEqual(mon.count("if (!monitor_events_register_event("), 2)
        self.assertIn("sigchld_start", mon)
        self.assertIn("first_process.store(true", dm)
        self.assertLess(main_c.index("if (!parse_pid(argv[2], &pid))"),
                        main_c.index("rezygiskd_zygote_restart()"))


    def test_phase4_hardening(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        inj = (root / "ReZygisk/loader/src/ptracer/inject_zn.c").read_text()
        elf = (root / "ReZygisk/loader/src/common/elf_util.c").read_text()
        lkm = (root / "stealth-lkm/zn_spoof.c").read_text()

        self.assertNotIn("REG_SP - 0x800", inj)
        self.assertIn("scratch_addr", inj)
        self.assertNotIn("strstr(info->dlpi_name", elf)
        self.assertIn("elf_path_matches", elf)
        self.assertIn("!status_probe_registered || !exec_probe_registered", lkm)
        self.assertIn("zn_kernel_supported", lkm)


    def test_c07_map_fixed_noreplace(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        ih = (root / "ReZygisk/loader/src/injector/inline_hook.c").read_text()
        fn = ih[ih.index("static uint8_t *alloc_near_page"):ih.index("#define INSN_BTI_JC")]

        # Reject a hint-relocated mapping: only the exact requested address is in
        # AArch64 branch range of the target.
        self.assertIn("p != (void *)candidates[k]", fn)
        self.assertIn("munmap(p, tramp_sz)", fn)
        self.assertIn("uintptr_t base = target & ~(uintptr_t)(ps - 1)", fn)


    def test_r09_bounded_shutdown_join(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        rsrc = root / "ReZygisk/zygiskd-rs/src"
        lib = (rsrc / "lib.rs").read_text()
        main = (rsrc / "daemon_main.rs").read_text()
        zh = (rsrc / "zn_handlers.rs").read_text()
        mods = (rsrc / "modules.rs").read_text()
        diag = (rsrc / "diag.rs").read_text()

        self.assertIn("SHORT_WORKERS", lib)
        self.assertIn("join_workers_before_shutdown", lib)
        self.assertIn("is_finished()", lib)
        # Join point must run after serve returns and before global teardown.
        self.assertLess(main.index("serve::serve("), main.index("join_workers_before_shutdown"))
        self.assertLess(main.index("join_workers_before_shutdown"), main.index("companion_clear()"))
        # Short-lived, state-mutating workers are tracked; long-lived companion
        # callbacks in companion_runner.rs are deliberately not.
        self.assertIn("track_worker", zh)
        self.assertIn("track_worker", mods)
        self.assertIn("track_worker", diag)


    def test_p08_stamps_daemon_and_libzygisk(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        bp = (root / "combined/build.py").read_text()
        elf = (root / "ReZygisk/loader/src/common/elf_util.c").read_text()
        librs = (root / "ReZygisk/zygiskd-rs/src/lib.rs").read_text()
        dmk = (root / "ReZygisk/zygiskd/Makefile").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()

        # packaging must validate every shipped native binary, not just the ZN pair
        self.assertIn('"zygiskd": daemon_bytes', bp)
        self.assertIn('"libzygisk.so"', bp)
        # native stamp survives LTO/strip
        self.assertIn("zksu_build_version", elf)
        self.assertIn("__attribute__((used, retain))", elf)
        # rust daemon stamp comes from the build environment and is emitted at startup
        self.assertIn('option_env!("ZKSU_VERSION")', librs)
        self.assertIn("ZKSU_VERSION=", dmk)
        self.assertIn("ZKSU_VERSION", dm)


    def test_p08_rejects_mismatched_daemon_stamp(self):
        self.loader.write_bytes(self.loader_bytes + b"v1.0.0-606-aaaaaaa-release")
        self.daemon.write_bytes(self.daemon_bytes + b"v1.0.0-607-bbbbbbb-release")
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"different build versions", result.stderr)


    def test_zygote_reflection_jni_hook(self):
        root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
        hk = (root / "ReZygisk/loader/src/injector/hook.c").read_text()
        jh = (root / "ReZygisk/loader/src/injector/jni_hooks.h").read_text()
        gen = (root / "ReZygisk/loader/src/injector/gen_jni_hooks.py").read_text()

        self.assertIn("hook_zygote_jni_methods", hk)
        self.assertIn("getDeclaredMethods", hk)
        self.assertIn("getParameterTypes", hk)
        self.assertIn("amethod_get_data((uintptr_t)art_method)", hk)
        self.assertIn("jni_desc_from_class_name", hk)
        self.assertEqual(jh.count("hook_zygote_jni_methods"), 3)
        self.assertEqual(gen.count("hook_zygote_jni_methods"), 3)
        # Probing fallback must remain for ROMs where reflection fails.
        self.assertEqual(jh.count("hook_jni_methods(env, clz"), 3)


if __name__ == "__main__":
    unittest.main()
