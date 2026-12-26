//! Root implementation detection and policy queries (KernelSU, APatch, Magisk).
//! Pure-Rust port of `zygiskd/src/root_impl/{common,kernelsu,apatch,magisk}.c`.

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CString};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

const MIN_KSU_VERSION: i32 = 10940;
const MIN_APATCH_VERSION: i32 = 10655;
const MIN_MAGISK_VERSION: i32 = 26402;

const KSU_INSTALL_MAGIC1: c_int = 0xDEADBEEFu32 as c_int;
const KSU_INSTALL_MAGIC2: c_int = 0xCAFEBABEu32 as c_int;

const CMD_GET_VERSION: c_ulong = 2;
const CMD_UID_GRANTED_ROOT: c_ulong = 12;
const CMD_UID_SHOULD_UMOUNT: c_ulong = 13;
const CMD_GET_MANAGER_UID: c_ulong = 16;
const CMD_HOOK_MODE: c_ulong = 0xC0DEAD1A;

// aarch64 Linux syscall number for reboot(2)
const SYS_REBOOT: c_long = 142;

// _IOC(dir, 'K', nr, 0) on Linux
const KSU_IOCTL_UID_GRANTED_ROOT: c_ulong = (3 << 30) | (0x4b << 8) | 8;
const KSU_IOCTL_UID_SHOULD_UMOUNT: c_ulong = (3 << 30) | (0x4b << 8) | 9;
const KSU_IOCTL_GET_MANAGER_UID: c_ulong = (2 << 30) | (0x4b << 8) | 10;
const KSU_IOCTL_SET_FEATURE: c_ulong = (1 << 30) | (0x4b << 8) | 14;
const KSU_IOCTL_GET_HOOK_MODE: c_ulong = (2 << 30) | (0x4b << 8) | 98;
const KSU_IOCTL_HOOK_TYPE: c_ulong = (2 << 30) | (0x4b << 8) | 101;

#[repr(C)]
struct KsuUidGrantedRootCmd {
    uid: u32,
    granted: u8,
}

#[repr(C)]
struct KsuUidShouldUmountCmd {
    uid: u32,
    should_umount: u8,
}

#[repr(C)]
struct KsuGetManagerUidCmd {
    uid: u32,
}

#[repr(C)]
struct KsuSetFeatureCmd {
    feature_id: u32,
    value: u64,
}

#[repr(C)]
struct KsuGetHookModeCmd {
    mode: [u8; 16],
}

#[repr(C)]
struct KsuHookTypeCmd {
    hook_type: [u8; 32],
}

#[cfg(target_os = "android")]
use crate::sys::__system_property_get;
use crate::sys::{ioctl, prctl, syscall};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KsuVariant {
    Official,
    Next,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    None,
    Multiple,
    KernelSU(KsuVariant),
    APatch,
    Magisk,
}

pub struct RootManager {
    pub kind: RootKind,
    ksu_fd: Option<OwnedFd>,
    ksu_uses_ioctl: bool,
    ksu_supports_mgr_uid: bool,
    magisk_path: String,
}

fn get_property(name: &str) -> String {
    #[cfg(target_os = "android")]
    {
        let Ok(cname) = CString::new(name) else { return String::new() };
        let mut buf = [0u8; 92];
        let n = unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr().cast::<c_char>()) };
        if n > 0 {
            let len = (n as usize).min(buf.len());
            return String::from_utf8_lossy(&buf[..len]).into_owned();
        }
        String::new()
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name;
        String::new()
    }
}

fn exec_output(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    Some(s.trim_end_matches('\n').to_owned())
}

fn is_isolated_service(uid: u32) -> bool {
    let app_id = uid % 100_000;
    (90_000..100_000).contains(&app_id)
}

impl RootManager {
    pub fn detect() -> Self {
        let mut mgr = Self {
            kind: RootKind::None,
            ksu_fd: None,
            ksu_uses_ioctl: false,
            ksu_supports_mgr_uid: false,
            magisk_path: String::new(),
        };

        let ksu = mgr.detect_ksu();
        let apatch = Self::detect_apatch();
        let magisk = mgr.detect_magisk();

        let count = usize::from(ksu.is_some()) + usize::from(apatch) + usize::from(magisk);
        mgr.kind = if count >= 2 {
            RootKind::Multiple
        } else if let Some(v) = ksu {
            RootKind::KernelSU(v)
        } else if apatch {
            RootKind::APatch
        } else if magisk {
            RootKind::Magisk
        } else {
            RootKind::None
        };

        mgr
    }

    pub fn name(&self) -> &'static str {
        match self.kind {
            RootKind::None => "None",
            RootKind::Multiple => "Multiple",
            RootKind::KernelSU(KsuVariant::Official) => "KernelSU",
            RootKind::KernelSU(KsuVariant::Next) => "KernelSU Next",
            RootKind::APatch => "APatch",
            RootKind::Magisk => "Magisk",
        }
    }

    fn detect_ksu(&mut self) -> Option<KsuVariant> {
        let mut fd: c_int = -1;
        if get_property("ro.board.platform") != "waydroid" {
            unsafe {
                syscall(
                    SYS_REBOOT,
                    KSU_INSTALL_MAGIC1 as c_long,
                    KSU_INSTALL_MAGIC2 as c_long,
                    0 as c_long,
                    &raw mut fd,
                );
            }
        }

        if fd < 0 {
            let mut reply_ok: c_int = 0;
            let mut version: c_int = 0;
            unsafe {
                prctl(
                    KSU_INSTALL_MAGIC1,
                    CMD_GET_VERSION,
                    &raw mut version,
                    0usize,
                    &raw mut reply_ok,
                );
            }
            if version < MIN_KSU_VERSION || !Path::new("/data/adb/ksu/bin/ksud").exists() {
                return None;
            }
            let mut mode = [0u8; 16];
            unsafe {
                prctl(
                    KSU_INSTALL_MAGIC1,
                    CMD_HOOK_MODE,
                    mode.as_mut_ptr(),
                    std::ptr::null_mut::<c_void>(),
                    &raw mut reply_ok,
                );
            }
            let variant = if mode[0] != 0 { KsuVariant::Next } else { KsuVariant::Official };

            reply_ok = 0;
            unsafe {
                prctl(
                    KSU_INSTALL_MAGIC1,
                    CMD_GET_MANAGER_UID,
                    std::ptr::null_mut::<c_void>(),
                    std::ptr::null_mut::<c_void>(),
                    &raw mut reply_ok,
                );
            }
            self.ksu_supports_mgr_uid = reply_ok == KSU_INSTALL_MAGIC1;
            return Some(variant);
        }

        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if !Path::new("/data/adb/ksu/bin/ksud").exists() {
            return None;
        }

        let mut hook_mode = KsuGetHookModeCmd { mode: [0u8; 16] };
        let r_mode = unsafe { ioctl(owned.as_raw_fd(), KSU_IOCTL_GET_HOOK_MODE, &raw mut hook_mode) };
        let is_next = if r_mode == 0 && hook_mode.mode[0] != 0 {
            true
        } else {
            let mut hook_type = KsuHookTypeCmd { hook_type: [0u8; 32] };
            let r_type = unsafe { ioctl(owned.as_raw_fd(), KSU_IOCTL_HOOK_TYPE, &raw mut hook_type) };
            r_type == 0 && hook_type.hook_type[0] != 0
        };

        let variant = if is_next { KsuVariant::Next } else { KsuVariant::Official };
        self.ksu_fd = Some(owned);
        self.ksu_uses_ioctl = true;
        Some(variant)
    }

    /// Tell KernelSU to hand umount responsibility to ReZygisk.
    /// Must only be called once the daemon socket is bound and ready to serve.
    pub fn disable_ksu_umount(&self) {
        if let Some(ref fd) = self.ksu_fd
            && self.ksu_uses_ioctl {
                let cmd = KsuSetFeatureCmd { feature_id: 1, value: 0 };
                unsafe {
                    ioctl(fd.as_raw_fd(), KSU_IOCTL_SET_FEATURE, &raw const cmd);
                }
            }
    }

    fn detect_apatch() -> bool {
        if !Path::new("/data/adb/ap/bin/apd").exists() {
            return false;
        }
        let path_env = std::env::var("PATH").unwrap_or_default();
        if !path_env.contains("/data/adb/ap/bin") {
            return false;
        }
        let Some(out) = exec_output("/data/adb/apd", &["-V"]) else { return false };
        let ver: i32 = out.strip_prefix("apd ").and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        (MIN_APATCH_VERSION..=999_999).contains(&ver)
    }

    fn detect_magisk(&mut self) -> bool {
        for cand in [
            "/sbin/magisk64",
            "/sbin/magisk",
            "/debug_ramdisk/magisk64",
            "/debug_ramdisk/magisk",
        ] {
            if Path::new(cand).exists() {
                self.magisk_path = cand.to_owned();
                break;
            }
        }
        if self.magisk_path.is_empty() {
            return false;
        }
        let Some(out) = exec_output(&self.magisk_path, &["-V"]) else { return false };
        out.trim().parse::<i32>().is_ok_and(|v| v >= MIN_MAGISK_VERSION)
    }

    pub fn uid_granted_root(&self, uid: u32) -> bool {
        match self.kind {
            RootKind::KernelSU(_) => self.ksu_uid_granted_root(uid),
            RootKind::APatch => apatch_lookup(uid, "").is_some_and(|(r, _)| r),
            RootKind::Magisk => {
                let sql = format!("select 1 from policies where uid={uid} and policy=2 limit 1");
                exec_output(&self.magisk_path, &["--sqlite", &sql])
                    .is_some_and(|s| !s.is_empty())
            }
            _ => false,
        }
    }

    pub fn uid_should_umount(&self, uid: u32, process: &str) -> bool {
        match self.kind {
            RootKind::KernelSU(_) => self.ksu_uid_should_umount(uid),
            RootKind::APatch => apatch_lookup(uid, process).is_some_and(|(_, u)| u),
            RootKind::Magisk => {
                let safe = process.replace('\'', "''");
                let sql = format!("SELECT 1 FROM denylist WHERE '{safe}' LIKE process || '%' LIMIT 1");
                exec_output(&self.magisk_path, &["--sqlite", &sql])
                    .is_some_and(|s| !s.is_empty())
            }
            _ => false,
        }
    }

    pub fn uid_is_manager(&self, uid: u32) -> bool {
        match self.kind {
            RootKind::KernelSU(variant) => self.ksu_uid_is_manager(uid, variant),
            RootKind::APatch => fs::metadata("/data/user_de/0/me.bmax.apatch")
                .is_ok_and(|m| m.uid() == uid),
            RootKind::Magisk => {
                let pkg = exec_output(
                    &self.magisk_path,
                    &["--sqlite", "select value from strings where key=\"requester\" limit 1"],
                )
                .and_then(|s| s.strip_prefix("value=").map(str::to_owned))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "com.topjohnwu.magisk".to_owned());
                fs::metadata(format!("/data/user_de/0/{pkg}"))
                    .is_ok_and(|m| m.uid() == uid)
            }
            _ => false,
        }
    }

    fn ksu_uid_granted_root(&self, uid: u32) -> bool {
        if let Some(ref fd) = self.ksu_fd
            && self.ksu_uses_ioctl {
                let mut cmd = KsuUidGrantedRootCmd { uid, granted: 0 };
                let r = unsafe { ioctl(fd.as_raw_fd(), KSU_IOCTL_UID_GRANTED_ROOT, &raw mut cmd) };
                return r == 0 && cmd.granted != 0;
            }
        let mut granted: u8 = 0;
        let mut result: u32 = 0;
        unsafe {
            prctl(
                KSU_INSTALL_MAGIC1,
                CMD_UID_GRANTED_ROOT,
                uid as c_ulong,
                &raw mut granted,
                &raw mut result,
            );
        }
        result as c_int == KSU_INSTALL_MAGIC1 && granted != 0
    }

    fn ksu_uid_should_umount(&self, uid: u32) -> bool {
        if let Some(ref fd) = self.ksu_fd
            && self.ksu_uses_ioctl {
                let mut cmd = KsuUidShouldUmountCmd { uid, should_umount: 0 };
                let r = unsafe { ioctl(fd.as_raw_fd(), KSU_IOCTL_UID_SHOULD_UMOUNT, &raw mut cmd) };
                return r == 0 && cmd.should_umount != 0;
            }
        let mut umount: u8 = 0;
        let mut result: u32 = 0;
        unsafe {
            prctl(
                KSU_INSTALL_MAGIC1,
                CMD_UID_SHOULD_UMOUNT,
                uid as c_ulong,
                &raw mut umount,
                &raw mut result,
            );
        }
        result as c_int == KSU_INSTALL_MAGIC1 && umount != 0
    }

    fn ksu_uid_is_manager(&self, uid: u32, variant: KsuVariant) -> bool {
        if let Some(ref fd) = self.ksu_fd
            && self.ksu_uses_ioctl {
                let mut cmd = KsuGetManagerUidCmd { uid: 0 };
                let r = unsafe { ioctl(fd.as_raw_fd(), KSU_IOCTL_GET_MANAGER_UID, &raw mut cmd) };
                return r == 0
                    && (10_000..100_000).contains(&cmd.uid)
                    && (uid % 100_000) == cmd.uid;
            }
        if self.ksu_supports_mgr_uid {
            let mut reply_ok: c_int = 0;
            let mut mgr_uid: u32 = 0;
            unsafe {
                prctl(
                    KSU_INSTALL_MAGIC1,
                    CMD_GET_MANAGER_UID,
                    &raw mut mgr_uid,
                    std::ptr::null_mut::<c_void>(),
                    &raw mut reply_ok,
                );
            }
            return reply_ok == KSU_INSTALL_MAGIC1
                && (10_000..100_000).contains(&mgr_uid)
                && (uid % 100_000) == mgr_uid;
        }
        let path = match variant {
            KsuVariant::Official => "/data/user_de/0/me.weishu.kernelsu",
            KsuVariant::Next => "/data/user_de/0/com.rifsxd.ksunext",
        };
        fs::metadata(path).is_ok_and(|m| m.uid() == uid)
    }
}

/// Returns `(root_granted, umount_needed)` from APatch's CSV config text.
fn apatch_lookup_text(text: &str, uid: u32, process: &str) -> Option<(bool, bool)> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split(',');
        let (Some(proc_name), Some(exclude), Some(allow), Some(uid_str)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let Ok(row_uid) = uid_str.trim().parse::<u32>() else { continue };
        let entry = (proc_name, row_uid, allow.trim() == "1", exclude.trim() == "1");
        if row_uid == uid {
            return Some((entry.2, entry.3));
        }
        rows.push(entry);
    }
    if is_isolated_service(uid) && !process.is_empty() {
        for (proc_name, _, allow, exclude) in rows {
            if !proc_name.is_empty() && process.starts_with(proc_name) {
                return Some((allow, exclude));
            }
        }
    }
    None
}

fn apatch_lookup(uid: u32, process: &str) -> Option<(bool, bool)> {
    let text = fs::read_to_string("/data/adb/ap/package_config").ok()?;
    apatch_lookup_text(&text, uid, process)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl RootManager {
        /// Test-only constructor (cfg(test)): a manager with the given kind and no live handles,
        /// so daemon_main tests can drive handle_request/send_controller_info without syscalls.
        pub(crate) fn for_test(kind: RootKind) -> Self {
            Self {
                kind,
                ksu_fd: None,
                ksu_uses_ioctl: false,
                ksu_supports_mgr_uid: false,
                magisk_path: String::new(),
            }
        }
    }

    // ---- RULE-024: detection constants and version gates ----
    // The gates themselves (detect_ksu/detect_apatch/detect_magisk) are inline inside functions
    // that issue syscalls and exec fixed absolute paths; they cannot be unit-tested without
    // extraction (see PHASE1_TEST_MAP.md). What is pinned here is every pure piece that exists.

    #[test]
    fn rule024_min_version_constants() {
        assert_eq!(MIN_KSU_VERSION, 10940);
        assert_eq!(MIN_APATCH_VERSION, 10655);
        assert_eq!(MIN_MAGISK_VERSION, 26402);
    }

    fn common_mk_value(text: &str, key: &str) -> Option<i32> {
        text.lines().find_map(|l| {
            let rest = l.strip_prefix(key)?.trim_start().strip_prefix("?=")?;
            rest.trim().parse().ok()
        })
    }

    #[test]
    fn rule024_daemon_constants_equal_installer_constants_in_common_mk() {
        // Duplicated, not single-source (owner note): values must keep matching for the three shared ones.
        let mk = include_str!("../../common.mk");
        assert_eq!(common_mk_value(mk, "MIN_KSU_VERSION"), Some(MIN_KSU_VERSION));
        assert_eq!(common_mk_value(mk, "MIN_APATCH_VERSION"), Some(MIN_APATCH_VERSION));
        assert_eq!(common_mk_value(mk, "MIN_MAGISK_VERSION"), Some(MIN_MAGISK_VERSION));
        // MIN_KSUD_VERSION is installer-only (no daemon constant).
        assert_eq!(common_mk_value(mk, "MIN_KSUD_VERSION"), Some(11425));
    }

    #[test]
    fn rule024_root_kind_names() {
        let n = |k| RootManager::for_test(k).name();
        assert_eq!(n(RootKind::None), "None");
        assert_eq!(n(RootKind::Multiple), "Multiple");
        assert_eq!(n(RootKind::KernelSU(KsuVariant::Official)), "KernelSU");
        assert_eq!(n(RootKind::KernelSU(KsuVariant::Next)), "KernelSU Next");
        assert_eq!(n(RootKind::APatch), "APatch");
        assert_eq!(n(RootKind::Magisk), "Magisk");
    }

    #[test]
    fn rule024_none_and_multiple_have_no_policy_answers() {
        for k in [RootKind::None, RootKind::Multiple] {
            let m = RootManager::for_test(k);
            assert!(!m.uid_granted_root(10123));
            assert!(!m.uid_should_umount(10123, "com.example"));
            assert!(!m.uid_is_manager(10123));
        }
    }

    #[test]
    fn rule024_exec_output_trims_trailing_newlines_only() {
        // The Magisk/APatch version gates parse exec_output("... -V"); pin its trimming.
        assert_eq!(exec_output("sh", &["-c", "printf '26402\\n\\n'"]).as_deref(), Some("26402"));
        assert_eq!(exec_output("sh", &["-c", "printf ' 7 \\n'"]).as_deref(), Some(" 7 "));
        assert_eq!(exec_output("/nonexistent/zn-binary", &[]), None);
    }

    #[test]
    fn apatch_lookup_handles_blank_malformed_and_isolated() {
        let csv = "pkg,exclude,allow,uid,to_uid,sctx\n\nbadline\ncom.example.app,1,0,10123,0,u\ncom.root.app,0,1,10200,0,u\n";
        assert_eq!(apatch_lookup_text(csv, 10200, ""), Some((true, false)));
        assert_eq!(apatch_lookup_text(csv, 99001, "com.example.app:iso"), Some((false, true)));
        // Shorter process must not falsely match longer pkg name.
        assert_eq!(apatch_lookup_text(csv, 99001, "com.ex"), None);
    }
}
