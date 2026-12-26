//! Main daemon loop, mount-namespace helper, and controller socket messaging.
//! Pure-Rust port of `zygiskd/src/zygiskd.c`, `main.c`, and remaining `utils.c`.

use crate::companion_runner::{legacy_companion_entry, spawn_companion_common, zn_companion_entry};
use crate::diag;
use crate::framing::{read_exact, read_string, write_all};
use crate::modules;
use crate::mountinfo;
use crate::root_impl::{RootKind, RootManager};
use crate::serve;
use crate::zn_handlers;
use std::ffi::{c_int, c_void, CString};
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const PATH_MODULES_DIR: &str = "/data/adb/modules";
const TMP_PATH: &str = crate::paths::STATE_DIR;
const CONTROLLER_SOCKET: &str = concat!(state_dir!(), "/init_monitor");
const PATH_CP_NAME: &str = concat!(state_dir!(), "/ipc64.sock");
const ARCH_STR: &str = "arm64-v8a";
const ZKSU_VERSION: &str = "v1.0.0";

// 64-bit controller commands (LP_SELECT(32, 64))
const ZYGOTE_INJECTED: u8 = 4;
const DAEMON_SET_INFO: u8 = 6;
const DAEMON_SET_ERROR_INFO: u8 = 8;

// ProcessFlags
const PROCESS_GRANTED_ROOT: u32 = 1 << 0;
const PROCESS_ON_DENYLIST: u32 = 1 << 1;
const PROCESS_IS_MANAGER: u32 = 1 << 27;
const PROCESS_ROOT_IS_APATCH: u32 = 1 << 28;
const PROCESS_ROOT_IS_KSU: u32 = 1 << 29;
const PROCESS_ROOT_IS_MAGISK: u32 = 1 << 30;
const PROCESS_IS_FIRST_STARTED: u32 = 1 << 31;

const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0o2000000;
const CLONE_NEWNS: c_int = 0x0002_0000;
const SIGPIPE: c_int = 13;
const SIG_IGN: usize = 1;

#[cfg(all(target_os = "android", not(test)))]
use crate::sys::__android_log_write;
use crate::sys::{
    _exit, bind, close, connect, execv, fcntl, fork, gettid, kill, listen, lsetxattr, sendto,
    setns, signal, socket, socketpair, unshare, waitpid, SockAddrUn,
};

fn log_msg(prio: c_int, msg: &str) {
    #[cfg(all(target_os = "android", not(test)))]
    {
        let text = CString::new(msg.replace('\0', "")).unwrap_or_default();
        unsafe { __android_log_write(prio, c"zygiskd64".as_ptr(), text.as_ptr()) };
    }
    #[cfg(any(not(target_os = "android"), test))]
    {
        let _ = prio;
        eprintln!("[zygiskd64] {msg}");
    }
}

fn log_info(msg: &str) {
    log_msg(4, msg);
}

fn log_err(msg: &str) {
    log_msg(6, msg);
}

fn set_socket_create_context(ctx: &str) {
    if let Ok(mut f) = fs::OpenOptions::new().write(true).open("/proc/thread-self/attr/sockcreate")
        && f.write_all(ctx.as_bytes()).is_ok() {
            return;
        }
    let tid = unsafe { gettid() };
    let path = format!("/proc/self/task/{tid}/attr/sockcreate");
    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&path) {
        let _ = f.write_all(ctx.as_bytes());
    }
}

fn make_sockaddr_un(path: &str) -> Option<SockAddrUn> {
    let bytes = path.as_bytes();
    if bytes.len() >= 108 {
        return None;
    }
    let mut addr = SockAddrUn { sun_family: AF_UNIX as u16, sun_path: [0u8; 108] };
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    Some(addr)
}

fn unix_datagram_sendto(path: &str, buf: &[u8]) {
    let Ok(cur) = fs::read_to_string("/proc/self/attr/current") else { return };
    set_socket_create_context(&cur);

    if let Some(addr) = make_sockaddr_un(path) {
        let fd = unsafe { socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let alen = std::mem::size_of::<SockAddrUn>() as u32;
            let aptr = (&raw const addr).cast::<c_void>();
            if unsafe { connect(owned.as_raw_fd(), aptr, alen) } == 0 {
                unsafe { sendto(owned.as_raw_fd(), buf.as_ptr().cast::<c_void>(), buf.len(), 0, aptr, alen) };
            }
        }
    }

    set_socket_create_context("u:r:zygote:s0");
}

fn create_daemon_socket() -> Option<OwnedFd> {
    set_socket_create_context("u:r:zygote:s0");
    let _ = fs::remove_file(PATH_CP_NAME);

    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let addr = make_sockaddr_un(PATH_CP_NAME)?;
    let alen = std::mem::size_of::<SockAddrUn>() as u32;
    if unsafe { bind(owned.as_raw_fd(), (&raw const addr).cast::<c_void>(), alen) } != 0 {
        return None;
    }
    let _ = fs::set_permissions(PATH_CP_NAME, std::os::unix::fs::PermissionsExt::from_mode(0o660));
    if let Ok(cpath) = CString::new(PATH_CP_NAME) {
        let ctx = b"u:object_r:sys_ipc_file:s0\0";
        let rc = unsafe {
            lsetxattr(
                cpath.as_ptr(),
                c"security.selinux".as_ptr(),
                ctx.as_ptr().cast::<c_void>(),
                ctx.len(),
                0,
            )
        };
        if rc != 0 {
            zn_handlers::log_warn("create_daemon_socket: lsetxattr(security.selinux) failed");
        }
    }
    if unsafe { listen(owned.as_raw_fd(), 128) } != 0 {
        return None;
    }
    Some(owned)
}

fn switch_mount_namespace(pid: i32) -> bool {
    let path = format!("/proc/{pid}/ns/mnt");
    let Ok(file) = fs::File::open(&path) else { return false };
    unsafe { setns(file.as_raw_fd(), CLONE_NEWNS) == 0 }
}

struct MnsCache {
    clean: Option<OwnedFd>,
    mounted: Option<OwnedFd>,
    generation: u64,
}

static MNS_CACHE: Mutex<MnsCache> = Mutex::new(MnsCache {
    clean: None,
    mounted: None,
    generation: 0,
});
// Serializes namespace helper creation (and cache resets) so concurrent requests build it once.
static MNS_BUILD: Mutex<()> = Mutex::new(());

const F_SETFD: c_int = 2;
const SIGKILL: c_int = 9;
const ZYGISKD_FALLBACK_PATH: &str = concat!(module_dir!(), "/bin/zygiskd64");

fn mns_helper_entry(cfd: RawFd, pid: i32, clean: bool, source: &str, is_magisk: bool) {
    serve::set_timeouts(cfd, 5);
    let mut ok = switch_mount_namespace(pid);
    if ok && clean {
        ok = unsafe { unshare(CLONE_NEWNS) == 0 };
        if ok {
            ok = mountinfo::umount_root(source, is_magisk);
        }
    }
    let _ = write_all(cfd, &[u8::from(ok)]);
    if ok {
        let mut ack = [0u8; 1];
        let _ = read_exact(cfd, &mut ack);
    }
    unsafe { close(cfd) };
}

fn save_mns_fd(pid: i32, clean: bool, root_kind: RootKind) -> Option<RawFd> {
    let _build = MNS_BUILD.lock().unwrap_or_else(|p| p.into_inner());
    let start_gen = {
        let g = MNS_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if clean {
            if let Some(ref fd) = g.clean {
                return Some(fd.as_raw_fd());
            }
        } else if let Some(ref fd) = g.mounted {
            return Some(fd.as_raw_fd());
        }
        g.generation
    };

    let mut sv = [-1; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, &raw mut sv) } != 0 {
        return None;
    }
    let parent_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    let (source, is_magisk) = match root_kind {
        RootKind::KernelSU(_) => ("KSU", false),
        RootKind::APatch => ("APatch", false),
        _ => ("magisk", true),
    };
    let self_exe = fs::read_link("/proc/self/exe")
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .filter(|s| !s.ends_with(" (deleted)") && std::path::Path::new(s).exists())
        .unwrap_or_else(|| ZYGISKD_FALLBACK_PATH.to_owned());
    let c_path = CString::new(self_exe).ok()?;
    let c_proc = CString::new(argv0_str()).ok()?;
    let c_cmd = CString::new("mns-helper").ok()?;
    let c_fd = CString::new(child_fd.as_raw_fd().to_string()).ok()?;
    let c_pid = CString::new(pid.to_string()).ok()?;
    let c_clean = CString::new(if clean { "1" } else { "0" }).ok()?;
    let c_src = CString::new(source).ok()?;
    let c_magisk = CString::new(if is_magisk { "1" } else { "0" }).ok()?;

    let fpid = unsafe { fork() };
    if fpid < 0 {
        return None;
    }
    if fpid == 0 {
        // Async-signal-safe child: no heap allocations before execv.
        unsafe {
            close(parent_fd.as_raw_fd());
            if fcntl(child_fd.as_raw_fd(), F_SETFD, 0) == -1 {
                _exit(1);
            }
            let argv = [
                c_proc.as_ptr(),
                c_cmd.as_ptr(),
                c_fd.as_ptr(),
                c_pid.as_ptr(),
                c_clean.as_ptr(),
                c_src.as_ptr(),
                c_magisk.as_ptr(),
                std::ptr::null(),
            ];
            execv(c_path.as_ptr(), argv.as_ptr());
            _exit(1);
        }
    }

    drop(child_fd);
    serve::set_timeouts(parent_fd.as_raw_fd(), 5);
    let mut succeeded = [0u8; 1];
    let ok = read_exact(parent_fd.as_raw_fd(), &mut succeeded).is_ok() && succeeded[0] == 1;
    let ns_fd = if ok {
        fs::File::open(format!("/proc/{fpid}/ns/mnt"))
            .ok()
            .map(|f| unsafe { OwnedFd::from_raw_fd(f.into_raw_fd()) })
    } else {
        unsafe { kill(fpid, SIGKILL) };
        None
    };

    if ns_fd.is_some() {
        let _ = write_all(parent_fd.as_raw_fd(), &[1]);
    }
    drop(parent_fd);

    loop {
        let w = unsafe { waitpid(fpid, std::ptr::null_mut(), 0) };
        if w == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }

    let owned = ns_fd?;
    let mut g = MNS_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if g.generation != start_gen {
        return None;
    }
    let slot = if clean { &mut g.clean } else { &mut g.mounted };
    if let Some(ref existing) = *slot {
        return Some(existing.as_raw_fd());
    }
    let raw = owned.as_raw_fd();
    *slot = Some(owned);
    Some(raw)
}

static ARGV0: OnceLock<String> = OnceLock::new();

struct DaemonCtx {
    root: RootManager,
    first_process: AtomicBool,
}

fn argv0_str() -> &'static str {
    ARGV0.get().map_or("zygiskd64", String::as_str)
}

fn zn_spawn_cb(id: &str, lib_fd: RawFd) -> c_int {
    spawn_companion_common(argv0_str(), "zn-companion", id, lib_fd, false)
}

fn legacy_spawn_cb(name: &str, lib_fd: RawFd) -> c_int {
    let a0 = argv0_str();
    let nice = a0.rsplit('/').next().unwrap_or(a0);
    let proc_name = format!("{nice}-{name}");
    spawn_companion_common(&proc_name, "companion", name, lib_fd, true)
}

fn read_u32(fd: RawFd) -> Option<u32> {
    let mut b = [0u8; 4];
    read_exact(fd, &mut b).ok()?;
    Some(u32::from_ne_bytes(b))
}

fn is_root_peer(client: RawFd) -> bool {
    zn_handlers::peer_cred(client).map(|c| c.uid) == Some(0)
}

/// Actions that must stay ordered with later connections: they run on the accept thread.
const INLINE_ACTIONS: &[u8] = &[0, 6];

/// UpdateMountNamespace accepts only a real process pid, never 0/1 or a value above i32::MAX.
fn valid_mns_pid(pid: u32) -> bool {
    (2..=i32::MAX as u32).contains(&pid)
}

fn handle_request(st: &DaemonCtx, action: u8, client: RawFd) -> bool {
    match action {
        0 => {
            // ZygoteInjected (root / zygote only)
            if !is_root_peer(client) {
                return false;
            }
            unix_datagram_sendto(CONTROLLER_SOCKET, &[ZYGOTE_INJECTED]);
        }
        1 => {
            // GetProcessFlags (root / zygote only)
            if !is_root_peer(client) {
                return false;
            }
            let Some(uid) = read_u32(client) else { return false };
            let mut proc_buf = [0u8; 257];
            let Ok(plen) = read_string(client, &mut proc_buf) else { return false };
            let proc_name = std::str::from_utf8(&proc_buf[..plen]).unwrap_or("");

            let mut flags = 0u32;
            if st.first_process.swap(false, Ordering::AcqRel) {
                flags |= PROCESS_IS_FIRST_STARTED;
            }
            if st.root.uid_is_manager(uid) {
                flags |= PROCESS_IS_MANAGER;
            } else {
                if st.root.uid_granted_root(uid) {
                    flags |= PROCESS_GRANTED_ROOT;
                }
                if st.root.uid_should_umount(uid, proc_name) {
                    flags |= PROCESS_ON_DENYLIST;
                }
            }
            flags |= match st.root.kind {
                RootKind::KernelSU(_) => PROCESS_ROOT_IS_KSU,
                RootKind::APatch => PROCESS_ROOT_IS_APATCH,
                RootKind::Magisk => PROCESS_ROOT_IS_MAGISK,
                _ => 0,
            };
            let _ = write_all(client, &flags.to_ne_bytes());
        }
        2 => {
            // GetInfo
            let flags: u32 = match st.root.kind {
                RootKind::KernelSU(_) => PROCESS_ROOT_IS_KSU,
                RootKind::APatch => PROCESS_ROOT_IS_APATCH,
                RootKind::Magisk => PROCESS_ROOT_IS_MAGISK,
                _ => 0,
            };
            let pid = std::process::id();
            if write_all(client, &flags.to_ne_bytes()).is_ok()
                && write_all(client, &pid.to_ne_bytes()).is_ok()
            {
                let _ = modules::write_info_names(client);
            }
        }
        3 => {
            // ReadModules
            let _ = modules::write_read_modules(client, PATH_MODULES_DIR, ARCH_STR);
        }
        4 => {
            // RequestCompanionSocket
            modules::handle_request_companion(client, legacy_spawn_cb);
        }
        5 => {
            // GetModuleDir
            modules::handle_get_module_dir(client, PATH_MODULES_DIR);
        }
        6 => {
            // ZygoteRestart (root / zygote only)
            if !is_root_peer(client) {
                return false;
            }
            crate::with_modules(|m| m.close_all_companions());
            st.first_process.store(true, Ordering::Release);
            diag::prune_zn_statuses();
            let _build = MNS_BUILD.lock().unwrap_or_else(|p| p.into_inner());
            let mut mns = MNS_CACHE.lock().unwrap_or_else(|p| p.into_inner());
            mns.clean = None;
            mns.mounted = None;
            mns.generation = mns.generation.wrapping_add(1);
        }
        7 => {
            // UpdateMountNamespace (root / zygote only)
            if !is_root_peer(client) {
                return false;
            }
            let Some(pid) = read_u32(client) else { return false };
            let mut mns = [0u8; 1];
            if read_exact(client, &mut mns).is_err() {
                return false;
            }
            if mns[0] > 1 {
                return false;
            }
            let our_pid = std::process::id();
            if write_all(client, &our_pid.to_ne_bytes()).is_err() {
                return false;
            }
            if !valid_mns_pid(pid) {
                let _ = write_all(client, &0u32.to_ne_bytes());
                return false;
            }
            let fd = save_mns_fd(pid as i32, mns[0] == 0, st.root.kind).unwrap_or(0) as u32;
            let _ = write_all(client, &fd.to_ne_bytes());
        }
        8 => {
            // RemoveModule (root / zygote only)
            if !is_root_peer(client) {
                let _ = write_all(client, &[0]);
                return false;
            }
            modules::handle_remove_module(client);
        }
        9 => {
            // StartZnCompanion
            zn_handlers::start_companion(client, zn_spawn_cb);
        }
        10 => {
            // RequestZnCompanionSocket
            zn_handlers::companion_socket(client, zn_spawn_cb);
        }
        11 => {
            // RegisterZnChannel
            zn_handlers::register_channel(client, crate::register_target);
        }
        12 => {
            // RequestZnCompanionConnect
            zn_handlers::companion_connect(client, |id, fd| {
                zn_handlers::send_or_respawn(id, fd, zn_spawn_cb)
            });
        }
        13 => {
            // ReportZnStatus
            zn_handlers::report_zn_status(client);
        }
        _ => {}
    }
    false
}

fn send_controller_info_to(root: &RootManager, sock_path: &str, modules_dir: &str) {
    let mut pkt = Vec::with_capacity(512);
    if matches!(root.kind, RootKind::None | RootKind::Multiple) {
        let msg = if root.kind == RootKind::None {
            "Unsupported environment: Unknown root implementation"
        } else {
            "Unsupported environment: Multiple root implementations found"
        };
        log_err(msg);
        pkt.push(DAEMON_SET_ERROR_INFO);
        pkt.extend_from_slice(&(msg.len() as u32).to_ne_bytes());
        pkt.extend_from_slice(msg.as_bytes());
        unix_datagram_sendto(sock_path, &pkt);
        std::process::exit(1);
    }

    crate::with_modules(|m| m.load(modules_dir, ARCH_STR));
    let names = crate::with_modules(|m| m.names());
    let impl_name = root.name();

    pkt.push(DAEMON_SET_INFO);
    pkt.extend_from_slice(&(impl_name.len() as u32).to_ne_bytes());
    pkt.extend_from_slice(impl_name.as_bytes());
    let count_pos = pkt.len();
    pkt.extend_from_slice(&0u32.to_ne_bytes());

    let mut sent_count = 0u32;
    for name in &names {
        let b = name.as_bytes();
        if pkt.len() + 4 + b.len() > 4096 {
            break;
        }
        pkt.extend_from_slice(&(b.len() as u32).to_ne_bytes());
        pkt.extend_from_slice(b);
        sent_count += 1;
    }
    pkt[count_pos..count_pos + 4].copy_from_slice(&sent_count.to_ne_bytes());
    unix_datagram_sendto(sock_path, &pkt);
    log_info("Sent root implementation and modules information to controller socket");
}

fn send_controller_info(root: &RootManager) {
    send_controller_info_to(root, CONTROLLER_SOCKET, PATH_MODULES_DIR);
}

pub fn run() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let argv0 = args.first().cloned().unwrap_or_else(|| "zygiskd64".to_owned());
    log_info("Welcome to ReZygiskd64 (pure Rust)");

    if let Some(cmd) = args.get(1).map(String::as_str) {
        match cmd {
            "companion" => {
                let Some(fd) = args.get(2).and_then(|s| s.parse::<RawFd>().ok()) else {
                    log_info("Usage: zygiskd companion <fd>");
                    return 1;
                };
                legacy_companion_entry(fd);
                return 0;
            }
            "zn-companion" => {
                let Some(fd) = args.get(2).and_then(|s| s.parse::<RawFd>().ok()) else {
                    log_info("Usage: zygiskd zn-companion <fd>");
                    return 1;
                };
                zn_companion_entry(fd);
                return 0;
            }
            "mns-helper" => {
                let (Some(fd), Some(pid), Some(clean), Some(src), Some(magisk)) = (
                    args.get(2).and_then(|s| s.parse::<RawFd>().ok()),
                    args.get(3).and_then(|s| s.parse::<i32>().ok()),
                    args.get(4).map(|s| s == "1"),
                    args.get(5).map(String::as_str),
                    args.get(6).map(|s| s == "1"),
                ) else {
                    return 1;
                };
                mns_helper_entry(fd, pid, clean, src, magisk);
                return 0;
            }
            "version" => {
                log_info(&format!("ReZygisk Daemon {ZKSU_VERSION} ({TMP_PATH})"));
                return 0;
            }
            "root" => {
                let root = RootManager::detect();
                log_info(&format!("Root implementation: {}", root.name()));
                return 0;
            }
            _ => {
                log_info("Usage: zygiskd [companion|zn-companion|version|root]");
                return 0;
            }
        }
    }

    if !switch_mount_namespace(1) {
        log_err("Failed to switch mount namespace");
        return 1;
    }

    let root = RootManager::detect();
    log_info(&format!("daemon build {}", crate::ZKSU_VERSION));
    log_info(&format!("Root implementation found: {}", root.name()));
    send_controller_info(&root);

    let Some(listener) = create_daemon_socket() else {
        log_err("Failed creating daemon socket");
        crate::with_modules(|m| m.clear());
        return 1;
    };

    root.disable_ksu_umount();
    let _ = ARGV0.set(argv0);
    unsafe { signal(SIGPIPE, SIG_IGN) };
    diag::flush_now();

    let ctx = DaemonCtx { root, first_process: AtomicBool::new(true) };
    if let Err(e) = serve::serve(listener.as_raw_fd(), 5, INLINE_ACTIONS, |action, fd| handle_request(&ctx, action, fd)) {
        log_err(&format!("accept loop ended: {e}"));
    }

    // INFO: serve() joins its own scoped workers, but ZN companion/status helpers
    // spawn detached workers. Give them a bounded window to finish before tearing
    // down the global tables they mutate; a stuck worker is detached at the deadline.
    crate::join_workers_before_shutdown(std::time::Duration::from_millis(500));

    diag::flush_now();
    drop(listener);
    crate::with_modules(|m| m.clear());
    crate::companion_clear();
    0
}

#[cfg(test)]
mod mns_pid_tests {
    use super::valid_mns_pid;

    #[test]
    fn rule020_rejects_pid_0_1_and_above_i32_max() {
        assert!(!valid_mns_pid(0));
        assert!(!valid_mns_pid(1));
        assert!(!valid_mns_pid(0x8000_0000));
        assert!(!valid_mns_pid(u32::MAX));
    }

    #[test]
    fn rule020_accepts_pid_2_4321_and_i32_max() {
        assert!(valid_mns_pid(2));
        assert!(valid_mns_pid(4321));
        assert!(valid_mns_pid(i32::MAX as u32));
    }
}

/// RULE-011 (action authorization matrix) and RULE-038 (startup/root gate) characterization.
/// Tests drive `handle_request` / `send_controller_info` with a `RootManager::for_test` and a
/// socketpair; the peer is this test process, so the denial tests need a non-root uid.
#[cfg(test)]
mod rule011_038_tests {
    use super::*;
    use std::io::Read;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    /// Serialises tests that touch the process-global module list.
    static GLOBAL: Mutex<()> = Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        GLOBAL.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn am_root() -> bool {
        unsafe { crate::sys::getuid() == 0 }
    }

    fn ctx(kind: RootKind) -> DaemonCtx {
        DaemonCtx { root: RootManager::for_test(kind), first_process: AtomicBool::new(true) }
    }

    /// Run `action` with `payload` already queued by the client; return (handler result, bytes the
    /// daemon replied, payload bytes it left unread).
    fn drive(st: &DaemonCtx, action: u8, payload: &[u8]) -> (bool, Vec<u8>, Vec<u8>) {
        let (srv, mut cli) = UnixStream::pair().unwrap();
        cli.write_all(payload).unwrap();
        let ret = handle_request(st, action, srv.as_raw_fd());
        srv.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        cli.read_to_end(&mut reply).unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        let mut left = Vec::new();
        let mut srv_r = srv;
        srv_r.set_nonblocking(true).unwrap();
        let _ = srv_r.read_to_end(&mut left);
        (ret, reply, left)
    }

    fn u32_payload(uid: u32, proc_name: &str) -> Vec<u8> {
        let mut p = uid.to_ne_bytes().to_vec();
        p.extend_from_slice(&proc_name.len().to_ne_bytes());
        p.extend_from_slice(proc_name.as_bytes());
        p
    }

    fn load_two_modules(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("zrs-rule011-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for m in ["mod_b", "mod_a"] {
            fs::create_dir_all(dir.join(m).join("zygisk")).unwrap();
            fs::write(dir.join(m).join("zygisk").join(format!("{ARCH_STR}.so")), b"elf").unwrap();
        }
        crate::with_modules(|l| l.load(dir.to_str().unwrap(), ARCH_STR));
        dir
    }

    // ------------------------------- RULE-011 -------------------------------

    #[test]
    fn rule011_constants_actions_and_flags() {
        assert_eq!(INLINE_ACTIONS, &[0u8, 6]);
        assert_eq!(PROCESS_GRANTED_ROOT, 1);
        assert_eq!(PROCESS_ON_DENYLIST, 2);
        assert_eq!(PROCESS_IS_MANAGER, 1 << 27);
        assert_eq!(PROCESS_ROOT_IS_APATCH, 1 << 28);
        assert_eq!(PROCESS_ROOT_IS_KSU, 1 << 29);
        assert_eq!(PROCESS_ROOT_IS_MAGISK, 1 << 30);
        assert_eq!(PROCESS_IS_FIRST_STARTED, 0x8000_0000);
    }

    #[test]
    fn rule011_non_root_peer_is_dropped_for_actions_0_1_6_7() {
        if am_root() {
            eprintln!("SKIPPED (running as uid 0; covered by rule011_root_peer_action1_flags)");
            return;
        }
        let _g = lock();
        let st = ctx(RootKind::None);
        for action in [0u8, 1, 6, 7] {
            let payload = u32_payload(10123, "com.example");
            let (ret, reply, left) = drive(&st, action, &payload);
            assert!(!ret, "action {action}");
            assert!(reply.is_empty(), "action {action} must not reply to a non-root peer");
            assert_eq!(left, payload, "action {action}: the check runs before any payload read");
        }
        // Action 1 denial happens before the first-process latch is consumed.
        assert!(st.first_process.load(Ordering::Acquire));
        // Action 6 denial leaves the latch unchanged (a processed restart would set it to true).
        st.first_process.store(false, Ordering::Release);
        let _ = drive(&st, 6, &[]);
        assert!(!st.first_process.load(Ordering::Acquire));
    }

    #[test]
    fn rule011_non_root_peer_action_8_is_dropped_with_a_zero_byte() {
        if am_root() {
            eprintln!("SKIPPED (running as uid 0)");
            return;
        }
        let _g = lock();
        let payload = 0usize.to_ne_bytes();
        let (ret, reply, left) = drive(&ctx(RootKind::None), 8, &payload);
        assert!(!ret);
        assert_eq!(reply, vec![0u8]);
        assert_eq!(left, payload.to_vec());
    }

    #[test]
    fn rule011_action_2_get_info_has_no_peer_check() {
        let _g = lock();
        let dir = load_two_modules("a2");
        for (kind, flag) in [
            (RootKind::KernelSU(crate::root_impl::KsuVariant::Official), PROCESS_ROOT_IS_KSU),
            (RootKind::KernelSU(crate::root_impl::KsuVariant::Next), PROCESS_ROOT_IS_KSU),
            (RootKind::APatch, PROCESS_ROOT_IS_APATCH),
            (RootKind::Magisk, PROCESS_ROOT_IS_MAGISK),
            (RootKind::None, 0),
            (RootKind::Multiple, 0),
        ] {
            let (ret, reply, left) = drive(&ctx(kind), 2, &[]);
            assert!(!ret);
            assert!(left.is_empty());
            let mut want = flag.to_ne_bytes().to_vec();
            want.extend_from_slice(&std::process::id().to_ne_bytes());
            want.extend_from_slice(&2usize.to_ne_bytes());
            for n in ["mod_a", "mod_b"] {
                want.extend_from_slice(&n.len().to_ne_bytes());
                want.extend_from_slice(n.as_bytes());
            }
            assert_eq!(reply, want, "{kind:?}");
        }
        crate::with_modules(|l| l.clear());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rule011_action_3_read_modules_has_no_peer_check() {
        let _g = lock();
        let dir = load_two_modules("a3");
        let (_, reply, _) = drive(&ctx(RootKind::Magisk), 3, &[]);
        let mut want = 2usize.to_ne_bytes().to_vec();
        for n in ["mod_a", "mod_b"] {
            let path = format!("{PATH_MODULES_DIR}/{n}/zygisk/{ARCH_STR}.so");
            want.extend_from_slice(&path.len().to_ne_bytes());
            want.extend_from_slice(path.as_bytes());
        }
        assert_eq!(reply, want);
        crate::with_modules(|l| l.clear());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rule011_actions_4_and_5_have_no_peer_check_and_consume_the_index() {
        let _g = lock();
        crate::with_modules(|l| l.clear());
        for action in [4u8, 5] {
            let idx = 99usize.to_ne_bytes();
            let (ret, reply, left) = drive(&ctx(RootKind::Magisk), action, &idx);
            assert!(!ret, "action {action}");
            assert_eq!(reply, vec![0u8], "action {action}: out-of-range index answered with 0");
            assert!(left.is_empty(), "action {action}: request was read, i.e. not dropped by a uid check");
        }
    }

    #[test]
    fn rule011_unknown_actions_are_ignored_without_reply_or_read() {
        let _g = lock();
        let st = ctx(RootKind::Magisk);
        for action in [14u8, 15, 100, 255] {
            let payload = [1u8, 2, 3, 4];
            let (ret, reply, left) = drive(&st, action, &payload);
            assert!(!ret);
            assert!(reply.is_empty());
            assert_eq!(left, payload.to_vec());
        }
    }

    #[test]
    fn rule011_root_peer_action1_flags() {
        // Only meaningful when the test binary itself runs as uid 0 (e.g. via rish): a root peer
        // gets a flags word, bit 31 only on the first call. As non-root this test checks nothing.
        if !am_root() {
            eprintln!("SKIPPED: needs uid 0 (run the test binary via rish); nothing was checked");
            return;
        }
        let st = ctx(RootKind::None);
        let payload = u32_payload(10123, "com.example");
        let (_, reply, _) = drive(&st, 1, &payload);
        assert_eq!(reply, PROCESS_IS_FIRST_STARTED.to_ne_bytes().to_vec());
        let (_, reply, _) = drive(&st, 1, &payload);
        assert_eq!(reply, 0u32.to_ne_bytes().to_vec());
    }

    // ------------------------------- RULE-038 -------------------------------

    #[test]
    fn rule038_socket_and_opcode_constants() {
        assert_eq!(CONTROLLER_SOCKET, "/data/adb/rezygisk-zn/init_monitor");
        assert_eq!(PATH_CP_NAME, "/data/adb/rezygisk-zn/ipc64.sock");
        assert_eq!(TMP_PATH, "/data/adb/rezygisk-zn");
        assert_eq!(ZYGOTE_INJECTED, 4);
        assert_eq!(DAEMON_SET_INFO, 6);
        assert_eq!(DAEMON_SET_ERROR_INFO, 8);
    }

    #[test]
    fn rule038_sockaddr_path_limit_is_107_bytes() {
        assert!(make_sockaddr_un(PATH_CP_NAME).is_some());
        assert!(make_sockaddr_un(&"a".repeat(107)).is_some());
        assert!(make_sockaddr_un(&"a".repeat(108)).is_none());
    }

    /// Child half of the exit tests: only acts when ZRS_RULE038_KIND is set by the parent test.
    #[test]
    fn rule038_exit_probe_child() {
        let Ok(kind) = std::env::var("ZRS_RULE038_KIND") else { return };
        let kind = match kind.as_str() {
            "none" => RootKind::None,
            "multiple" => RootKind::Multiple,
            other => panic!("unknown probe kind {other}"),
        };
        let sock = std::env::temp_dir().join(format!("zrs-rule038-{}.sock", std::process::id()));
        send_controller_info_to(&RootManager::for_test(kind), sock.to_str().unwrap(), "/nonexistent");
        // Must be unreachable: send_controller_info_to exits 1 for None/Multiple.
        std::process::exit(77);
    }

    fn run_probe(kind: &str) -> (Option<i32>, String) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "daemon_main::rule011_038_tests::rule038_exit_probe_child", "--nocapture"])
            .env("ZRS_RULE038_KIND", kind)
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    #[test]
    fn rule038_no_root_exits_1_with_unknown_root_message() {
        let (code, err) = run_probe("none");
        assert_eq!(code, Some(1), "stderr: {err}");
        assert!(err.contains("Unsupported environment: Unknown root implementation"), "stderr: {err}");
    }

    #[test]
    fn rule038_multiple_root_kind_is_rejected_with_exit_1() {
        let (code, err) = run_probe("multiple");
        assert_eq!(code, Some(1), "stderr: {err}");
        assert!(err.contains("Unsupported environment: Multiple root implementations found"), "stderr: {err}");
    }

    #[test]
    fn rule038_single_root_kinds_do_not_exit_and_load_modules() {
        let _g = lock();
        let sock = std::env::temp_dir().join(format!("zrs-rule038-ok-{}.sock", std::process::id()));
        for kind in [
            RootKind::KernelSU(crate::root_impl::KsuVariant::Official),
            RootKind::KernelSU(crate::root_impl::KsuVariant::Next),
            RootKind::APatch,
            RootKind::Magisk,
        ] {
            // Returning (instead of process::exit) is the pinned behaviour; use a nonexistent
            // socket and modules dir so running as root never mutates the live init_monitor.
            send_controller_info_to(&RootManager::for_test(kind), sock.to_str().unwrap(), "/nonexistent");
        }
        crate::with_modules(|l| l.clear());
    }
}
