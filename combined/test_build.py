import hashlib
import struct
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

BUILD = Path(__file__).resolve().parent / "build.py"
REPO_ROOT = Path(__file__).resolve().parent.parent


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
            # The real upstream installer and post-fs-data.sh, so every anchor build.py patches is exercised.
            "customize.sh": (REPO_ROOT / "ReZygisk/module/src/customize.sh").read_bytes(),
            "post-fs-data.sh": (REPO_ROOT / "ReZygisk/module/src/post-fs-data.sh").read_bytes(),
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

    def run_build(self, with_zygisk_so=True, stamp=b""):
        import os
        env = dict(os.environ)
        env.pop("ZYGISK_SO_ARM64", None)
        if with_zygisk_so:
            zso = self.root / "libzygisk.so"
            zso.write_bytes(fake_elf() + b"/data/adb/rezygisk-zn" + stamp)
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
        self.assertIn("read_string_or_reject(client, &mut lib_rel", rs)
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
        self.assertIn("if (!zn_lib_path_ok(lib) ||", zt_c)  # moved into zn_parse_rule (Phase 4)
        self.assertNotIn("if (lib_rel[0] == '/')", inj)

        self.assertIn("fn valid_mns_pid(pid: u32) -> bool", dm)
        self.assertIn("0u32.to_ne_bytes()", dm)

        self.assertIn("fn decide_connect(", zh)
        self.assertIn("write_all(client, &[0])", zh)


    def test_post_modernization_fixes(self):
        root = REPO_ROOT
        mon = (root / "ReZygisk/loader/src/ptracer/monitor.c").read_text()
        zh = (root / "ReZygisk/zygiskd-rs/src/zn_handlers.rs").read_text()
        app = (root / "combined/webroot/app.js").read_text()
        bld = (root / "combined/build.py").read_text()
        readme = (root / "combined/README.md").read_text()

        self.assertEqual(mon.count("HANDOFF_STOP_TIMEOUT_MS, false"), 0)
        zidx = mon.index("static bool inject_zn_target(int pid, const char *program) {")
        self.assertIn("ensure_daemon_created();", mon[zidx:zidx + 200])

        self.assertIn("len as usize >= std::mem::size_of::<Cred>()", zh)

        self.assertIn("data = null;", app)
        self.assertIn("Status unavailable", app)
        self.assertIn("const ok = await loadData();\n        await loadDiag();", app)

        self.assertIn('webroot/*.sha256', bld)
        self.assertIn("/proc/sys/kernel/osrelease", bld)
        self.assertNotIn("zn_handoff.c", readme)


    def test_performance_refactor(self):
        root = REPO_ROOT
        lib = (root / "ReZygisk/zygiskd-rs/src/lib.rs").read_text()
        reg = (root / "ReZygisk/zygiskd-rs/src/registry.rs").read_text()
        dm = (root / "ReZygisk/zygiskd-rs/src/daemon_main.rs").read_text()
        diag = (root / "ReZygisk/zygiskd-rs/src/diag.rs").read_text()

        self.assertIn("pub fn register_snapshot(", reg)
        self.assertIn("register_snapshot", lib)
        self.assertIn("r.clone()", lib)
        self.assertEqual(dm.count("save_mns_fd(pid as i32"), 1)
        self.assertIn("let json = format_zn_statuses(snapshot);", diag)
        self.assertIn("write_private(&tmp, &json)", diag)


    def test_stability_batch(self):
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        root = REPO_ROOT
        ih = (root / "ReZygisk/loader/src/injector/inline_hook.c").read_text()
        fn = ih[ih.index("static uint8_t *try_mmap_exact"):ih.index("#define INSN_BTI_JC")]

        # Reject a hint-relocated mapping: only the exact requested address is in
        # AArch64 branch range of the target.
        self.assertIn("p != (void *)addr", fn)
        self.assertIn("munmap(p, len)", fn)
        self.assertIn("try_mmap_exact(candidates[k], tramp_sz)", fn)
        self.assertIn("uintptr_t base = target & ~(uintptr_t)(ps - 1)", fn)


    def test_r09_bounded_shutdown_join(self):
        root = REPO_ROOT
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
        self.assertLess(main.index("join_workers_before_shutdown"), main.rindex("companion_clear()"))
        # Short-lived, state-mutating workers are tracked; long-lived companion
        # callbacks in companion_runner.rs are deliberately not.
        self.assertIn("track_worker", zh)
        self.assertIn("track_worker", mods)
        self.assertIn("track_worker", diag)


    def test_p08_stamps_daemon_and_libzygisk(self):
        root = REPO_ROOT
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
        root = REPO_ROOT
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
        # Probing fallback must remain for ROMs where reflection fails (with ART page stashing).
        self.assertEqual(jh.count("hook_jni_methods_impl(env, clz"), 3)
        self.assertIn("hook_jni_methods_impl(env, clz, methods, numMethods, false)", hk)
        self.assertIn("art_stash_failed", hk)



    # ---- Phase 5: pin, rebrand scan, 32-bit removal, manifest -------------------------------
    def test_phase5_packed_customize_is_arm64_only_and_parses(self):
        self.assertEqual(self.run_build().returncode, 0)
        with zipfile.ZipFile(self.out) as z:
            text = z.read("customize.sh").decode()
        for token in ("x86", "armeabi", "zygiskd32", "SUPPORTS_32BIT", "zygisk-ptrace32", 'MODPATH/lib"'):
            if token == "x86":
                # only the upstream platform whitelist may mention it
                self.assertEqual([l for l in text.splitlines() if "x86" in l and "ARCH" not in l and "CPU_ABIS" not in l], [])
                continue
            self.assertNotIn(token, text)
        import shutil
        f = self.root / "c.sh"
        f.write_text(text)
        for sh in ("/system/bin/sh", shutil.which("bash")):
            if sh and Path(sh).exists():
                r = subprocess.run([sh, "-n", str(f)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_phase5_ko_pin_is_baked_into_post_fs_data(self):
        self.assertEqual(self.run_build().returncode, 0)
        import hashlib
        with zipfile.ZipFile(self.out) as z:
            text = z.read("post-fs-data.sh").decode()
        self.assertIn('zn_lkm_pin_ok "$MODDIR/zn_spoof.ko" "%s"' % hashlib.sha256(self.lkm_bytes).hexdigest(), text)
        self.assertNotIn("@ZN_KO_SHA256@", text)

    def test_phase5_stale_rebrand_path_fails_the_build(self):
        # a packed script still pointing at /data/adb/rezygisk (no -zn) must stop the build
        e = dict(self.entries)
        e["extra.sh"] = b"echo /data/adb/modules/rezygisk/bin\n"
        make_rz(self.rz, e)
        r = self.run_build()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("stale pre-rebrand path", r.stderr.decode())
        self.assertFalse(self.out.exists())

    def test_phase5_stale_scan_boundaries(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("zn_build_p5", BUILD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for bad in (b"/data/adb/rezygisk", b"/data/adb/rezygisk/x", b"/data/adb/modules/rezygisk\n", b"/data/adb/modules_update/rezygisk"):
            self.assertTrue(mod.STALE_PATH.search(bad), bad)
        for good in (b"/data/adb/rezygisk-zn", b"/data/adb/modules/rezygisk-zn/bin", b"/data/adb/rezygiskd", b"/data/adb/modules/rezygisk_x"):
            self.assertFalse(mod.STALE_PATH.search(good), good)

    def test_phase5_c_and_rust_paths_agree(self):
        c = (REPO_ROOT / "ReZygisk/loader/src/include/zn_paths.h").read_text()
        r = (REPO_ROOT / "ReZygisk/zygiskd-rs/src/paths.rs").read_text()
        cid = re.search(r'#define ZN_MODULE_ID\s+"([^"]+)"', c).group(1)
        rid = re.search(r'MODULE_ID: &str = "([^"]+)"', r).group(1)
        self.assertEqual(cid, rid)
        self.assertIn('"/data/adb/" ZN_MODULE_ID', c)
        self.assertIn('"/data/adb/modules/" ZN_MODULE_ID', c)

    def test_phase5_manifest_matches_zip(self):
        import hashlib, json
        self.assertEqual(self.run_build().returncode, 0)
        man = json.loads(Path(str(self.out) + ".manifest.json").read_text())
        self.assertEqual(man["kernel_vermagic"], "6.12.0 SMP preempt ")
        self.assertIn("outer", man["git"])
        self.assertIn("ReZygisk", man["git"])
        with zipfile.ZipFile(self.out) as z:
            files = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if not n.endswith(("/", ".sha256"))}
        self.assertEqual(man["files"], files)
        self.assertEqual(man["files"]["zn_spoof.ko"], hashlib.sha256(self.lkm_bytes).hexdigest())


class Rule008VersionStampTest(unittest.TestCase):
    """RULE-008: version stamp derivation (combined/build.py build_version/patch_prop)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("combined_build_under_test", BUILD)
        cls.b = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.b)

    PROP = "id=rezygisk\nname=ReZygisk\nversion=v1.0.0\nversionCode=515\n"

    def test_rule008_agreeing_stamps_give_code_hash_and_full_stamp(self):
        blobs = {"a.so": b"xx v1.0.0-512-ab12cd3-release yy", "b": b"v1.0.0-512-ab12cd3-release"}
        self.assertEqual(self.b.build_version(blobs), ("512", "ab12cd3", "v1.0.0-512-ab12cd3-release"))

    def test_rule008_prop_version_and_code_from_stamp(self):
        v = self.b.build_version({"a": b"v1.0.0-512-ab12cd3-release"})
        out = self.b.patch_prop(self.PROP, v)
        self.assertIn("version=v1.0.0 (512-ab12cd3-release) + ZN\n", out)
        self.assertIn("versionCode=512\n", out)

    def test_rule008_debug_variant_is_displayed_as_debug(self):
        v = self.b.build_version({"a": b"v1.0.0-77-0abcdef-debug"})
        self.assertEqual(v, ("77", "0abcdef", "v1.0.0-77-0abcdef-debug"))
        self.assertIn("version=v1.0.0 (77-0abcdef-debug) + ZN\n", self.b.patch_prop(self.PROP, v))

    def test_rule008_displayed_prefix_is_hardcoded_v1_0_0(self):
        # Pins current behaviour: the stamp's own vX.Y.Z is not displayed.
        v = self.b.build_version({"a": b"v2.3.4-9-abc-release"})
        self.assertEqual(v, ("9", "abc", "v2.3.4-9-abc-release"))
        self.assertIn("version=v1.0.0 (9-abc-release) + ZN\n", self.b.patch_prop(self.PROP, v))

    def test_rule008_no_stamp_appends_zn_and_keeps_version_code(self):
        self.assertIsNone(self.b.build_version({"a": b"no stamp", "b": b"v1.0-3-x-release"}))
        out = self.b.patch_prop(self.PROP, None)
        self.assertIn("version=v1.0.0 + ZN\n", out)
        self.assertIn("versionCode=515\n", out)

    def test_rule008_differing_stamps_exit_naming_each_file(self):
        with self.assertRaises(SystemExit) as cm:
            self.b.build_version({"zygiskd": b"v1.0.0-607-bbbbbbb-release",
                                  "libzygisk_zn.so": b"v1.0.0-606-aaaaaaa-release"})
        msg = str(cm.exception.code)
        self.assertIn("different build versions", msg)
        self.assertIn("libzygisk_zn.so=v1.0.0-606-aaaaaaa-release, zygiskd=v1.0.0-607-bbbbbbb-release", msg)

    def test_rule008_release_vs_debug_of_same_code_also_differ(self):
        with self.assertRaises(SystemExit):
            self.b.build_version({"a": b"v1.0.0-5-abc-release", "b": b"v1.0.0-5-abc-debug"})

    def test_rule008_end_to_end_stamped_build_sets_prop_and_fixed_zip_time(self):
        t = BuildNativeOnlyTest("test_native_only_zip")
        t.setUp()
        try:
            stamp = b"v1.0.0-512-ab12cd3-release"
            for f, base in ((t.loader, t.loader_bytes), (t.ptracer, t.ptracer_bytes), (t.daemon, t.daemon_bytes)):
                f.write_bytes(base + stamp)
            result = t.run_build(stamp=stamp)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            with zipfile.ZipFile(t.out) as z:
                prop = z.read("module.prop").decode()
                self.assertIn("version=v1.0.0 (512-ab12cd3-release) + ZN", prop)
                self.assertIn("versionCode=512", prop)
                self.assertEqual({i.date_time for i in z.infolist()}, {(2026, 1, 1, 0, 0, 0)})
            # a stamp that is not the current ReZygisk commit is called out (stale build dir)
            self.assertIn("WARNING: binaries are stamped ab12cd3", result.stderr.decode())
        finally:
            t.tearDown()

    def test_rule008_end_to_end_unstamped_build_keeps_code(self):
        t = BuildNativeOnlyTest("test_native_only_zip")
        t.setUp()
        try:
            result = t.run_build()
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            with zipfile.ZipFile(t.out) as z:
                prop = z.read("module.prop").decode()
                self.assertIn("version=v1.0.0 + ZN", prop)
                self.assertIn("versionCode=515", prop)
        finally:
            t.tearDown()


class PackedScriptSyntaxTest(unittest.TestCase):
    """The scripts that build.py assembles from upstream + overlays must parse (an earlier
    overlay edit closed an `if` too early and the daemon never started at boot)."""

    def _packed(self, name, patch):
        import importlib.util
        spec = importlib.util.spec_from_file_location("zn_build", BUILD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        text = (REPO_ROOT / "ReZygisk/module/src" / name).read_text()
        return getattr(mod, patch)(text)

    def _sh_n(self, text):
        import shutil
        # mksh is Android's /system/bin/sh; fall back to any POSIX shell that supports `[[` like
        # the upstream scripts need (bash -n).
        shells = [c for c in ("/system/bin/sh", shutil.which("bash")) if c and Path(c).exists()]
        self.assertTrue(shells, "no shell available to syntax-check the packed scripts")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "s.sh"
            f.write_text(text)
            for sh in shells:
                r = subprocess.run([sh, "-n", str(f)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{sh} -n: {r.stderr}")

    def test_packed_post_fs_data_parses(self):
        self._sh_n(self._packed("post-fs-data.sh", "patch_post_fs_data"))

    def test_packed_service_parses(self):
        self._sh_n(self._packed("service.sh", "patch_service"))

    def test_packed_action_parses(self):
        action_text = (REPO_ROOT / "combined/overlay/action.sh").read_text()
        self._sh_n(action_text)
        self.assertIn("zn_diag.sh", action_text)
        self.assertIn("zn_status.sh", action_text)
        customize = self._packed("customize.sh", "patch_customize")
        self.assertRegex(customize, r'extract "\$ZIPFILE" \'action\.sh\'\s+"\$MODPATH"')
        self.assertIn('chmod 0755 "$MODPATH/action.sh"', customize)

    def test_action_parses_multiline_json(self):
        if not (Path("/system/bin/sh").exists() and Path("/system/bin/awk").exists()):
            self.skipTest("/system/bin/sh or /system/bin/awk unavailable")
        action_src = (REPO_ROOT / "combined/overlay/action.sh").read_text()
        with tempfile.TemporaryDirectory() as d:
            moddir = Path(d)
            web = moddir / "webroot"
            web.mkdir()
            action = moddir / "action.sh"
            action.write_text(action_src)
            (web / "zn_status.sh").write_text(
                "#!/system/bin/sh\n"
                "cat <<'EOF'\n"
                '{"version":"v1.0.0 (515-abc-release) + ZN","state":{\n'
                '  "zygisk": "ok"\n'
                '},"lkm":1,"susfs":"v1.5.5"}\n'
                "EOF\n"
            )
            (web / "zn_diag.sh").write_text(
                "#!/system/bin/sh\n"
                "cat <<'EOF'\n"
                '{"mode":"kexec",\n'
                '"traced":0,"zn_companion":1,\n'
                '"warns":2,"errors":0}\n'
                "EOF\n"
            )
            r = subprocess.run(["/system/bin/sh", str(action)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Version: v1.0.0 (515-abc-release) + ZN", r.stdout)
            self.assertIn("LKM: loaded · SUSFS: v1.5.5", r.stdout)
            self.assertIn("Monitor: kexec · Companion: up · Traced spawners: 0", r.stdout)
            self.assertIn("Counters: 2 warnings · 0 errors", r.stdout)

    def test_fdsan_guard_present(self):
        hook_c = (REPO_ROOT / "ReZygisk/loader/src/injector/hook.c").read_text()
        self.assertIn("android_fdsan_get_error_level", hook_c)
        self.assertIn("android_fdsan_set_error_level", hook_c)
        self.assertGreaterEqual(hook_c.count("fdsan_suppress("), 2)
        self.assertGreaterEqual(hook_c.count("fdsan_restore("), 2)

    def test_monitor_respawn_supervisor(self):
        pfsd = self._packed("post-fs-data.sh", "patch_post_fs_data")
        self._sh_n(pfsd)
        self.assertIn("zn_monitor_supervise()", pfsd)
        self.assertIn('wait "$_zm_pid"', pfsd)
        self.assertIn("_zm_max=3", pfsd)
        self.assertIn("_zm_window=60", pfsd)
        self.assertIn('"$_zm_rc" -eq 0', pfsd)
        self.assertNotIn("./bin/zygisk-ptrace64 monitor &", pfsd)


if __name__ == "__main__":
    unittest.main()
