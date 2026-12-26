//! ZN request handlers moved out of the C daemon: `RegisterZnChannel` and
//! `RequestZnCompanionConnect`. Both authenticate the caller with SO_PEERCRED and validate
//! every field before acting. The C daemon keeps companion spawning/respawn and passes it in
//! as a callback (`SendCb`), so the policy lives in one place.

use crate::companions::{SendResult, RESPAWN_MIN_INTERVAL};
use crate::framing::{read_exact, read_fd, read_string, write_all};
use crate::procfs::Real;
use crate::registry;
#[cfg(all(target_os = "android", not(test)))]
use crate::sys::__android_log_write;
use crate::sys::{connect, fcntl, getsockopt, gettid, socket, SockAddrUn};
use std::ffi::c_void;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const F_DUPFD_CLOEXEC: i32 = 1030;

const AF_UNIX: u16 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_CLOEXEC: i32 = 0o2000000;
const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;
const ZN_LIB_REL_MAX: usize = 128;

fn lib_rel_ok(rel: &str) -> bool {
    !rel.is_empty() && !rel.starts_with('/') && !rel.split('/').any(|seg| seg == "..")
}

/// One module-id rule for every ZN action (RULE-013/015/016/018): non-empty, not ".", no '/'
/// and no ".." anywhere.
fn valid_module_id(id: &str) -> bool {
    !(id.is_empty() || id == "." || id.contains('/') || id.contains(".."))
}

/// `read_string` that answers a failed or oversized read with a 0 reply byte, so the client never
/// waits for its timeout (RULE-013/018). Returns the length on success.
fn read_string_or_reject(client: RawFd, buf: &mut [u8]) -> Option<usize> {
    match read_string(client, buf) {
        Ok(n) => Some(n),
        Err(_) => {
            let _ = write_all(client, &[0]);
            None
        }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Cred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Credentials of the process on the other end of a unix socket.
pub fn peer_cred(fd: RawFd) -> Option<Cred> {
    let mut c = Cred::default();
    let mut len = std::mem::size_of::<Cred>() as u32;
    // SAFETY: c/len are valid for the call and sized for struct ucred.
    let r = unsafe { getsockopt(fd, SOL_SOCKET, SO_PEERCRED, (&raw mut c).cast::<c_void>(), &raw mut len) };
    (r == 0 && len as usize >= std::mem::size_of::<Cred>()).then_some(c)
}

/// Callback: spawn a ZN companion for `id` with borrowed `lib_fd`; returns owned `daemon_fd` (>= 0) or -1.
pub type SpawnCb = fn(id: &str, lib_fd: RawFd) -> i32;

static ZN_STARTING: std::sync::Mutex<Vec<(String, Vec<OwnedFd>)>> =
    std::sync::Mutex::new(Vec::new());

fn dup_cloexec(fd: RawFd) -> Option<OwnedFd> {
    // SAFETY: fcntl(F_DUPFD_CLOEXEC) returns a new owned fd or -1.
    let dup = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) };
    (dup >= 0).then(|| unsafe { OwnedFd::from_raw_fd(dup) })
}

fn call_spawn(spawn: SpawnCb, id: &str, lib_fd: RawFd) -> Option<OwnedFd> {
    let dfd = spawn(id, lib_fd);
    (dfd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(dfd) })
}

const BUSY_RETRY_MS: [u64; 4] = [5, 10, 20, 40];

/// Retry transient `SendResult::Busy` (EAGAIN on a full companion socket during bursty forks).
fn send_with_busy_retry(mut send_once: impl FnMut() -> SendResult) -> SendResult {
    let mut r = send_once();
    for &ms in &BUSY_RETRY_MS {
        if r != SendResult::Busy {
            return r;
        }
        crate::diag::record_busy_retry();
        std::thread::sleep(Duration::from_millis(ms));
        r = send_once();
    }
    r
}

/// Hand `fd` (borrowed) to companion `id` with marker `flag`. If the companion is dead/missing
/// and a remembered library exists, respawn it (rate-limited to once per 5s) and retry once.
pub fn send_or_respawn_flagged(id: &str, fd: RawFd, flag: u8, spawn: SpawnCb) -> bool {
    let r = send_with_busy_retry(|| crate::companion_send_once_flagged(id, fd, flag));
    match r {
        SendResult::Sent => return true,
        SendResult::Busy => {
            log_warn(&format!("ZN companion \"{id}\" stayed busy after retries"));
            return false;
        }
        SendResult::NoSuchCompanion | SendResult::Pruned => {}
    }

    let mut respawned = false;
    let lib_fd = {
        let mut libs = crate::ZN_SPAWN.lock().unwrap_or_else(|p| p.into_inner());
        if crate::companion_contains(id) {
            respawned = true;
            None
        } else {
            libs.prepare_respawn(id, Instant::now(), RESPAWN_MIN_INTERVAL)
        }
    };
    // Spawn outside ZN_SPAWN: a slow handshake must not block other companion requests.
    if let Some(lib_fd) = lib_fd {
        log_warn(&format!("ZN companion \"{id}\" died, respawning"));
        if let Some(dfd) = call_spawn(spawn, id, lib_fd.as_raw_fd()) {
            if crate::companion_register(id, dfd) {
                respawned = true;
                crate::diag::record_respawn();
            } else {
                respawned = crate::companion_contains(id);
            }
        }
    }

    respawned && send_with_busy_retry(|| crate::companion_send_once_flagged(id, fd, flag)) == SendResult::Sent
}

pub fn send_or_respawn(id: &str, fd: RawFd, spawn: SpawnCb) -> bool {
    send_or_respawn_flagged(id, fd, 0, spawn)
}

/// The first token of a declaration, validated like the C parser (`zn_parse_declaration`):
/// `name=<basename>` (non-empty, no '/') or `path=<absolute path>`.
fn decl_header_ok(token: &str) -> bool {
    match token.split_once('=') {
        Some(("name", v)) => !v.is_empty() && !v.contains('/'),
        Some(("path", v)) => v.starts_with('/'),
        _ => false,
    }
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const SYS_OPENAT2: std::ffi::c_long = 437;
const RESOLVE_BENEATH: u64 = 0x08;
const O_RDONLY: u64 = 0;
const O_CLOEXEC: u64 = 0o2000000;

/// Open `rel` inside `mod_dir` so the result cannot lie outside it (RESOLVE_BENEATH: in-tree
/// symlinks work, escaping ones and ".." fail). Never falls back to an unchecked open.
fn open_beneath(mod_dir: &str, rel: &str) -> Option<OwnedFd> {
    use std::ffi::c_long;
    use std::os::fd::AsRawFd;
    let dir = std::fs::File::open(mod_dir).ok()?;
    let rel = std::ffi::CString::new(rel).ok()?;
    let how = OpenHow { flags: O_RDONLY | O_CLOEXEC, mode: 0, resolve: RESOLVE_BENEATH };
    loop {
        // SAFETY: plain syscall with a valid dirfd, NUL-terminated path and open_how of the stated size.
        let fd = unsafe {
            crate::sys::syscall(
                SYS_OPENAT2,
                dir.as_raw_fd() as c_long,
                rel.as_ptr(),
                (&raw const how).cast::<std::ffi::c_void>(),
                std::mem::size_of::<OpenHow>() as c_long,
            )
        };
        if fd >= 0 {
            // SAFETY: a non-negative result is a fresh descriptor we now own.
            return Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        }
        if std::io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
}

/// Open exactly the relative library the injector matched for this target. The line must exist
/// in zn_modules.txt as a `companion` declaration with a valid header (same rules as the C
/// parser); no other line is considered.
fn open_verified_zn_lib_exact(mod_dir: &str, rel: &str) -> Option<OwnedFd> {
    if !lib_rel_ok(rel) {
        return None;
    }
    if std::path::Path::new(&format!("{mod_dir}/disable")).exists()
        || std::path::Path::new(&format!("{mod_dir}/remove")).exists()
    {
        return None;
    }
    let rules = {
        use std::io::Read;
        let mut text = String::new();
        std::fs::File::from(open_beneath(mod_dir, "zn_modules.txt")?).read_to_string(&mut text).ok()?;
        text
    };
    let mut matched = false;
    for line in rules.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 3 || !decl_header_ok(tokens[0]) || !tokens[1..tokens.len() - 1].contains(&"companion") {
            continue;
        }
        if *tokens.last()? == rel {
            matched = true;
            break;
        }
    }
    if !matched {
        return None;
    }
    open_beneath(mod_dir, rel)
}

/// `StartZnCompanion`: root callers may supply `lib_fd`; non-root registered system targets
/// must have their `.so` opened directly by the daemon from `/data/adb/modules/<id>/`.
pub fn start_companion(client: RawFd, spawn: SpawnCb) {
    let Some(cred) = peer_cred(client) else {
        log_warn("StartZnCompanion: peer_cred failed");
        let _ = write_all(client, &[0]);
        return;
    };
    let is_root = cred.uid == 0;
    if !is_root && !((cred.uid % 100_000) < 10_000 && crate::pid_in_target_tree(cred.pid)) {
        log_warn("StartZnCompanion: rejected unauthorized caller");
        let _ = write_all(client, &[0]);
        return;
    }

    let mut version = [0u8; 1];
    if read_exact(client, &mut version).is_err() || version[0] != 1 {
        log_warn("StartZnCompanion version mismatch (expected lib_rel-aware client)");
        let _ = write_all(client, &[0]);
        return;
    }

    let mut id_buf = [0u8; 256];
    let Some(id_len) = read_string_or_reject(client, &mut id_buf) else { return };
    let id = cstr(&id_buf, id_len).to_owned();
    if !valid_module_id(&id) {
        log_warn("StartZnCompanion: invalid module id");
        let _ = write_all(client, &[0]);
        return;
    }
    if !is_root && !crate::target_has_id(cred.pid, &id) {
        log_warn(&format!("StartZnCompanion: module '{id}' is not registered for caller {}", cred.pid));
        let _ = write_all(client, &[0]);
        return;
    }

    let mut lib_rel_buf = [0u8; ZN_LIB_REL_MAX];
    let Some(lib_rel_len) = read_string_or_reject(client, &mut lib_rel_buf) else {
        log_warn("StartZnCompanion: no library rel");
        return;
    };
    let lib_rel = cstr(&lib_rel_buf, lib_rel_len).to_owned();
    if !lib_rel_ok(&lib_rel) {
        log_warn("StartZnCompanion: invalid library rel");
        let _ = write_all(client, &[0]);
        return;
    }

    let Ok(raw_lib) = read_fd(client) else {
        log_warn("StartZnCompanion: no library fd");
        let _ = write_all(client, &[0]);
        return;
    };
    // SAFETY: read_fd transferred ownership of raw_lib to us.
    let caller_fd = unsafe { OwnedFd::from_raw_fd(raw_lib) };

    // Fast path: companion already running, reply immediately without spawning a thread.
    if crate::companion_contains(&id) {
        drop(caller_fd);
        let _ = write_all(client, &[1]);
        return;
    }

    let lib_fd = if is_root {
        caller_fd
    } else {
        drop(caller_fd);
        let Some(verified) = open_verified_zn_lib_exact(&format!("/data/adb/modules/{id}"), &lib_rel) else {
            log_warn(&format!("StartZnCompanion: could not verify library '{lib_rel}' for '{id}'"));
            let _ = write_all(client, &[0]);
            return;
        };
        verified
    };

    let Some(reply_fd) = dup_cloexec(client) else {
        log_warn("StartZnCompanion: failed duping client fd");
        let _ = write_all(client, &[0]);
        return;
    };

    // Coalesce concurrent StartZnCompanion requests for the same module id.
    {
        let mut starting = ZN_STARTING.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, waiters)) = starting.iter_mut().find(|(k, _)| k == &id) {
            if waiters.len() < 64 {
                waiters.push(reply_fd);
            } else {
                let _ = write_all(reply_fd.as_raw_fd(), &[0]);
            }
            return;
        }
        starting.push((id.clone(), vec![reply_fd]));
    }

    let id_for_err = id.clone();
    let spawned = std::thread::Builder::new().spawn(move || {
        let mut response = 1u8;
        if !crate::companion_contains(&id) {
            // Spawn outside ZN_SPAWN lock so a slow dlopen/handshake never stalls the serve loop.
            let spawned_fd = call_spawn(spawn, &id, lib_fd.as_raw_fd());
            crate::with_zn_spawn(|libs| {
                if crate::companion_contains(&id) {
                    drop(spawned_fd);
                } else if let Some(dfd) = spawned_fd {
                    if crate::companion_register(&id, dfd) {
                        libs.remember(&id, lib_fd, Instant::now());
                    } else {
                        response = 0;
                    }
                } else {
                    response = 0;
                }
            });
        }
        let waiters = {
            let mut starting = ZN_STARTING.lock().unwrap_or_else(|p| p.into_inner());
            starting
                .iter()
                .position(|(k, _)| k == &id)
                .map_or_default(|i| starting.swap_remove(i).1)
        };
        for wfd in waiters {
            let _ = write_all(wfd.as_raw_fd(), &[response]);
        }
    });

    if let Ok(handle) = spawned {
        crate::track_worker(handle);
    } else {
        log_warn("StartZnCompanion: failed creating worker thread");
        let waiters = {
            let mut starting = ZN_STARTING.lock().unwrap_or_else(|p| p.into_inner());
            starting
                .iter()
                .position(|(k, _)| k == &id_for_err)
                .map_or_default(|i| starting.swap_remove(i).1)
        };
        for wfd in waiters {
            let _ = write_all(wfd.as_raw_fd(), &[0]);
        }
    }
}

/// `RequestZnCompanionSocket`: system-uid callers only. Clears timeouts before handoff,
/// hands `client` to companion `id` with ack-flag `1` (companion writes `1` before module
/// callback so response never races with module traffic), and writes `0` on failure.
/// Eligibility for `RequestZnCompanionSocket` once the caller is known to be in the system uid
/// range: a safe module id (RULE-015), and for non-root a target registered for that id.
fn decide_socket(cred: Cred, id: &str, has_id: impl Fn(i32, &str) -> bool) -> Result<(), &'static str> {
    if !valid_module_id(id) {
        return Err("id");
    }
    if cred.uid != 0 && !has_id(cred.pid, id) {
        return Err("not registered");
    }
    Ok(())
}

pub fn companion_socket(client: RawFd, spawn: SpawnCb) {
    let Some(cred) = peer_cred(client) else {
        log_warn("RequestZnCompanionSocket: peer_cred failed");
        crate::diag::record_reject();
        let _ = write_all(client, &[0]);
        return;
    };
    if (cred.uid % 100_000) >= 10_000 {
        log_warn("RequestZnCompanionSocket: rejected non-system caller");
        crate::diag::record_reject();
        let _ = write_all(client, &[0]);
        return;
    }

    let mut id_buf = [0u8; 256];
    let Some(id_len) = read_string_or_reject(client, &mut id_buf) else { return };
    let id = cstr(&id_buf, id_len);
    if let Err(why) = decide_socket(cred, id, crate::target_has_id) {
        log_warn(&format!("RequestZnCompanionSocket: rejected ({why}) module '{id}' pid {}", cred.pid));
        crate::diag::record_reject();
        let _ = write_all(client, &[0]);
        return;
    }

    crate::serve::set_timeouts(client, 0);
    if send_or_respawn_flagged(id, client, 1, spawn) {
        crate::diag::record_direct_ok();
    } else {
        crate::diag::record_direct_failed();
        let _ = write_all(client, &[0]);
    }
}

/// Daemon log (logcat, WARN). Plain stderr under `cargo test`.
pub(crate) fn log_warn(msg: &str) {
    #[cfg(all(target_os = "android", not(test)))]
    {
        let text = std::ffi::CString::new(msg.replace('\0', "")).unwrap_or_default();
        // SAFETY: both strings are NUL-terminated and outlive the call.
        unsafe { __android_log_write(5, c"zygiskd-rs".as_ptr(), text.as_ptr()) };
    }
    #[cfg(not(all(target_os = "android", not(test))))]
    eprintln!("{msg}");
}

fn read_u32(fd: RawFd) -> Option<u32> {
    let mut b = [0u8; 4];
    read_exact(fd, &mut b).ok()?;
    Some(u32::from_ne_bytes(b))
}

fn cstr(buf: &[u8], n: usize) -> &str {
    std::str::from_utf8(&buf[..n.min(buf.len())]).unwrap_or("")
}

/// `RegisterZnChannel`: only root (the ptracer) may report an injected target pid.
pub fn register_channel(client: RawFd, register: impl FnOnce(i32, String) -> bool) {
    register_channel_as(client, peer_cred(client).map(|c| c.uid), register);
}

/// `register` reports whether the target was recorded; the reply is 1 only then (RULE-016: a
/// skipped registration used to be answered with 1).
fn register_channel_as(client: RawFd, peer_uid: Option<u32>, register: impl FnOnce(i32, String) -> bool) {
    let reply = |v: u8| {
        let _ = write_all(client, &[v]);
    };

    if peer_uid != Some(0) {
        crate::diag::record_reject();
        reply(0);
        return;
    }

    let mut id = [0u8; 256];
    let Some(pid) = read_u32(client) else {
        reply(0);
        return;
    };
    let Some(id_len) = read_string_or_reject(client, &mut id) else { return };
    let id = cstr(&id, id_len).to_owned();
    if !valid_module_id(&id) {
        reply(0);
        return;
    }

    if pid > 1 && pid <= i32::MAX as u32 && register(pid as i32, id) {
        reply(1);
    } else {
        reply(0);
    }
}

pub fn report_zn_status(client: RawFd) {
    let Some(cred) = peer_cred(client) else { return };
    if cred.uid != 0 && (cred.uid % 100_000) >= 10_000 {
        return;
    }

    let mut id_buf = [0u8; 256];
    let Ok(id_len) = read_string(client, &mut id_buf) else { return };
    let mut ok_byte = [0u8; 1];
    if read_exact(client, &mut ok_byte).is_err() {
        return;
    }
    let mut detail_buf = [0u8; 256];
    let Ok(detail_len) = read_string(client, &mut detail_buf) else { return };

    let id = cstr(&id_buf, id_len);
    if !valid_module_id(id) {
        return;
    }
    if cred.uid != 0 && !crate::target_has_id(cred.pid, id) {
        return;
    }
    let detail = cstr(&detail_buf, detail_len);
    crate::diag::record_zn_status(id, ok_byte[0] != 0, detail);
}

/// Parse "znt.app.<pid>.<slot>" into the pid.
pub fn parse_app_name(name: &str) -> Option<i32> {
    let rest = name.strip_prefix("znt.app.")?;
    let (pid, slot) = rest.split_once('.')?;
    if slot.is_empty() || !slot.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pid: i64 = pid.parse().ok()?;
    (pid > 1 && pid <= i32::MAX as i64).then_some(pid as i32)
}

/// Write the SELinux label used for sockets created by this thread.
fn set_sockcreate(label: &str) {
    // Fast path: avoids gettid() and heap allocation on modern kernels (including Android 16/6.12).
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/proc/thread-self/attr/sockcreate")
        && f.write_all(label.as_bytes()).is_ok() {
            return;
        }
    let tid = unsafe { gettid() };
    let path = format!("/proc/self/task/{tid}/attr/sockcreate");
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&path) {
        let _ = f.write_all(label.as_bytes());
    }
}

/// Connect to an abstract AF_UNIX listener, applying `SO_SNDTIMEO` before `connect()`.
fn connect_abstract(name: &[u8], timeout_secs: i64, sockcreate_label: Option<&str>) -> io::Result<OwnedFd> {
    if name.is_empty() || name.len() >= 108 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }

    let mut sa = SockAddrUn { sun_family: AF_UNIX, sun_path: [0u8; 108] };
    sa.sun_path[1..1 + name.len()].copy_from_slice(name);
    let addr_len = (std::mem::size_of::<u16>() + 1 + name.len()) as u32;

    if let Some(label) = sockcreate_label {
        set_sockcreate(label);
    }
    // SAFETY: standard AF_UNIX socket creation.
    let raw = unsafe { socket(AF_UNIX as i32, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if sockcreate_label.is_some() {
        set_sockcreate(DAEMON_LABEL);
    }
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: we own the newly created descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    crate::serve::set_snd_timeout(fd.as_raw_fd(), timeout_secs);

    loop {
        // SAFETY: sa is valid for addr_len bytes.
        let r = unsafe { connect(fd.as_raw_fd(), (&raw const sa).cast::<c_void>(), addr_len) };
        if r == 0 {
            // Clear the connect timeout before handing the socket to the companion module.
            crate::serve::set_snd_timeout(fd.as_raw_fd(), 0);
            return Ok(fd);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

const LABELS: [&str; 3] = ["u:r:ksu:s0", "u:r:su:s0", "u:r:magisk:s0"];
const DAEMON_LABEL: &str = "u:r:zygote:s0";
static LAST_LABEL: AtomicUsize = AtomicUsize::new(0);

/// Pure decision for `RequestZnCompanionConnect`. Returns the listener pid or a rejection reason.
///
/// The caller's tree must be registered for `id` itself, not merely for some module (SEC-015).
fn decide_connect(
    id: &str,
    name: &str,
    cred: Option<Cred>,
    in_target_tree_for_id: impl Fn(i32, &str) -> bool,
    is_descendant: impl Fn(i32, i32) -> bool,
) -> Result<i32, &'static str> {
    if !valid_module_id(id) {
        return Err("id");
    }
    let npid = parse_app_name(name).ok_or("name")?;
    let cred = cred.ok_or("peercred")?;
    if cred.uid != 0 || !in_target_tree_for_id(cred.pid, id) || !is_descendant(npid, cred.pid) {
        return Err("caller");
    }
    Ok(npid)
}

/// `RequestZnCompanionConnect`: connect (from the daemon's unrestricted context) to the abstract
/// listener an app child opened and give that connection to the module's ZN companion.
pub fn companion_connect(client: RawFd, send: impl Fn(&str, RawFd) -> bool) {
    let mut id = [0u8; 256];
    let mut name = [0u8; 108];

    let Some(idn) = read_string_or_reject(client, &mut id) else { return };
    let Some(nn) = read_string_or_reject(client, &mut name) else { return };
    let (id, name) = (cstr(&id, idn), cstr(&name, nn));

    // The request must come from a root process inside an injected target tree, and the
    // named listener pid must be that process or its descendant. Every rejection writes a
    // reply byte so the client never waits for its full timeout.
    let npid = match decide_connect(
        id,
        name,
        peer_cred(client),
        crate::target_has_id,
        |child, parent| registry::is_descendant(child, parent, &Real),
    ) {
        Ok(pid) => pid,
        Err(why) => {
            crate::diag::record_reject();
            log_warn(&format!("zn app-connect rejected ({why}): {name}"));
            let _ = write_all(client, &[0]);
            return;
        }
    };

    let mut response = 0u8;
    let start = LAST_LABEL.load(Ordering::Relaxed) % LABELS.len();
    for step in 0..LABELS.len() {
        let idx = (start + step) % LABELS.len();
        // The label applies to sockets created by this thread; SO_SNDTIMEO is applied before connect().
        let conn = match connect_abstract(name.as_bytes(), 1, Some(LABELS[idx])) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(_) => break,
        };
        if idx != start {
            LAST_LABEL.store(idx, Ordering::Relaxed);
        }

        // Only hand the companion to the real owner of the listener (anyone could have
        // pre-bound the predictable abstract name).
        match peer_cred(conn.as_raw_fd()) {
            Some(l) if l.pid == npid => {
                if send(id, conn.as_raw_fd()) {
                    response = 1;
                }
            }
            _ => log_warn(&format!("zn app-connect {name}: listener owner mismatch")),
        }
        break;
    }

    if response == 1 {
        crate::diag::record_direct_ok();
    } else {
        crate::diag::record_direct_failed();
    }
    let _ = write_all(client, &[response]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn busy_retry_succeeds_and_caps() {
        let mut attempts = 0;
        let res = send_with_busy_retry(|| {
            attempts += 1;
            if attempts < 3 { SendResult::Busy } else { SendResult::Sent }
        });
        assert_eq!(res, SendResult::Sent);
        assert_eq!(attempts, 3);

        let mut capped = 0;
        let res = send_with_busy_retry(|| {
            capped += 1;
            SendResult::Busy
        });
        assert_eq!(res, SendResult::Busy);
        assert_eq!(capped, 1 + BUSY_RETRY_MS.len());
    }

    #[test]
    fn app_name_parsing() {
        assert_eq!(parse_app_name("znt.app.1234.5"), Some(1234));
        assert_eq!(parse_app_name("znt.app.1.0"), None);
        assert_eq!(parse_app_name("znt.app.99999999999.0"), None);
        assert_eq!(parse_app_name("znt.app.12."), None);
        assert_eq!(parse_app_name("znt.app.12.x"), None);
        assert_eq!(parse_app_name("znt.app.12"), None);
        assert_eq!(parse_app_name("other.12.0"), None);
        assert_eq!(parse_app_name("znt.app.-5.0"), None);
    }

    #[test]
    fn peer_cred_is_ourselves() {
        let (a, b) = UnixStream::pair().unwrap();
        let c = peer_cred(a.as_raw_fd()).unwrap();
        assert_eq!(c.pid as u32, std::process::id());
        drop(b);
    }

    #[test]
    fn register_rejects_non_root() {
        // Tests run unprivileged on-device (uid != 0): a non-root caller must get 0 and register nothing.
        let (srv, mut cli) = UnixStream::pair().unwrap();
        let mine = unsafe { libc_getuid() };
        let mut called = false;
        cli.write_all(&[0u8; 0]).unwrap();
        register_channel(srv.as_raw_fd(), |_, _| { called = true; true });
        use std::io::Read;
        let mut r = [9u8; 1];
        cli.read_exact(&mut r).unwrap();
        if mine == 0 { return; }
        assert_eq!(r[0], 0);
        assert!(!called);
    }

    #[test]
    fn connect_abstract_roundtrip() {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};

        let name = format!("zrs-test-abstract-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();

        let client = connect_abstract(name.as_bytes(), 2, None).unwrap();
        let (srv, _) = listener.accept().unwrap();
        let cred = peer_cred(client.as_raw_fd()).unwrap();
        assert_eq!(cred.pid as u32, std::process::id());
        drop(srv);
    }

    #[test]
    fn open_verified_zn_lib_skips_comments_and_traversal() {
        let dir = std::env::temp_dir().join(format!("zrs-znlib-test-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("zrs-znlib-outside-{}.so", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&outside);
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        std::fs::write(dir.join("lib/good.so"), b"elf").unwrap();
        std::fs::write(dir.join("companion"), b"not-a-lib").unwrap();
        std::fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("lib/escape.so")).unwrap();
        std::fs::write(
            dir.join("zn_modules.txt"),
            "# name=foo companion lib/good.so\nname=bad companion\nname=bar companion ../evil.so\nname=esc companion lib/escape.so\nname=baz companion lib/good.so\n",
        )
        .unwrap();
        let d = dir.to_str().unwrap();
        assert!(open_verified_zn_lib_exact(d, "lib/good.so").is_some());
        assert!(open_verified_zn_lib_exact(d, "companion").is_none());
        assert!(open_verified_zn_lib_exact(d, "../evil.so").is_none());
        assert!(open_verified_zn_lib_exact(d, "lib/escape.so").is_none());
        std::fs::write(dir.join("disable"), b"").unwrap();
        assert!(open_verified_zn_lib_exact(d, "lib/good.so").is_none());
        let _ = std::fs::remove_file(dir.join("disable"));
        std::fs::write(dir.join("remove"), b"").unwrap();
        assert!(open_verified_zn_lib_exact(d, "lib/good.so").is_none());
        let _ = std::fs::remove_file(dir.join("remove"));
        std::fs::write(dir.join("zn_modules.txt"), "# name=foo companion lib/good.so\n").unwrap();
        assert!(open_verified_zn_lib_exact(d, "lib/good.so").is_none());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&outside);
    }

    #[test]
    fn open_verified_zn_lib_exact_selects_requested_line() {
        use std::os::fd::AsRawFd;

        let dir = std::env::temp_dir().join(format!("zrs-znlib-exact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        std::fs::write(dir.join("lib/first.so"), b"first").unwrap();
        std::fs::write(dir.join("lib/second.so"), b"second").unwrap();
        std::fs::write(
            dir.join("zn_modules.txt"),
            "name=foo companion lib/first.so\nname=bar companion lib/second.so\n",
        )
        .unwrap();

        let fd = open_verified_zn_lib_exact(dir.to_str().unwrap(), "lib/second.so").unwrap();
        let opened = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        assert!(opened.ends_with("lib/second.so"), "unexpected fd target: {opened:?}");
        assert!(open_verified_zn_lib_exact(dir.to_str().unwrap(), "../evil.so").is_none());
        assert!(open_verified_zn_lib_exact(dir.to_str().unwrap(), "lib/missing.so").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rule025_cred(uid: u32, pid: i32) -> Option<Cred> {
        Some(Cred { pid, uid, gid: 0 })
    }

    #[test]
    fn rule025_decide_connect_rejection_reasons() {
        let yes = |_: i32, _: &str| true;
        let desc = |_: i32, _: i32| true;
        assert_eq!(decide_connect("mod_a", "other.12.0", rule025_cred(0, 5000), yes, desc), Err("name"));
        assert_eq!(decide_connect("mod_a", "znt.app.1.0", rule025_cred(0, 5000), yes, desc), Err("name"));
        assert_eq!(decide_connect("mod_a", "znt.app.5000.3", None, yes, desc), Err("peercred"));
        assert_eq!(decide_connect("mod_a", "znt.app.5000.3", rule025_cred(10123, 5000), yes, desc), Err("caller"));
        assert_eq!(decide_connect("mod_a", "znt.app.5000.3", rule025_cred(0, 5000), |_, _| false, desc), Err("caller"));
        assert_eq!(decide_connect("mod_a", "znt.app.5000.3", rule025_cred(0, 5000), yes, |_, _| false), Err("caller"));
    }

    #[test]
    fn rule025_decide_connect_accepts_root_in_tree_descendant() {
        assert_eq!(
            decide_connect(
                "mod_a",
                "znt.app.5001.3",
                rule025_cred(0, 5000),
                |p, _| p == 5000,
                |c, p| c == 5001 && p == 5000,
            ),
            Ok(5001),
        );
    }

    // ---- RULE-014: non-root companion library verification (open_verified_zn_lib_exact) ----

    struct Rule014Dir(std::path::PathBuf);
    impl Rule014Dir {
        fn new(tag: &str, rules: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("zrs-rule014-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("lib")).unwrap();
            std::fs::write(dir.join("lib/good.so"), b"elf").unwrap();
            std::fs::write(dir.join("zn_modules.txt"), rules).unwrap();
            Rule014Dir(dir)
        }
        fn open(&self, rel: &str) -> Option<OwnedFd> {
            open_verified_zn_lib_exact(self.0.to_str().unwrap(), rel)
        }
    }
    impl Drop for Rule014Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rule014_declared_companion_line_opens_canonical_file() {
        let d = Rule014Dir::new("ok", "name=foo companion lib/good.so\n");
        let fd = d.open("lib/good.so").expect("declared companion must open");
        let target = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        assert_eq!(target, std::fs::canonicalize(d.0.join("lib/good.so")).unwrap());
    }

    #[test]
    fn rule014_other_path_than_declared_is_none() {
        let d = Rule014Dir::new("other", "name=foo companion lib/good.so\n");
        std::fs::write(d.0.join("lib/other.so"), b"elf").unwrap();
        assert!(d.open("lib/other.so").is_none());
    }

    #[test]
    fn rule014_comment_line_is_not_a_declaration() {
        let d = Rule014Dir::new("comment", "# name=foo companion lib/good.so\n  # name=foo companion lib/good.so\n");
        assert!(d.open("lib/good.so").is_none());
    }

    #[test]
    fn rule014_fewer_than_three_tokens_is_none() {
        let d = Rule014Dir::new("short", "name=foo companion\nname=foo\n\ncompanion\n");
        assert!(d.open("companion").is_none());
        assert!(d.open("lib/good.so").is_none());
    }

    #[test]
    fn rule014_companion_token_must_be_between_first_and_last() {
        // no companion token at all
        let d = Rule014Dir::new("nocomp", "name=foo lib/good.so\nname=foo flag lib/good.so\n");
        assert!(d.open("lib/good.so").is_none());
        // companion is the first token / the last token
        let d = Rule014Dir::new("pos", "companion name=foo lib/good.so\nname=foo lib/good.so companion\n");
        std::fs::write(d.0.join("companion"), b"not-a-lib").unwrap();
        assert!(d.open("lib/good.so").is_none());
        assert!(d.open("companion").is_none());
        // companion anywhere in the middle is enough
        let d = Rule014Dir::new("mid", "name=foo a companion b lib/good.so\n");
        assert!(d.open("lib/good.so").is_some());
    }

    #[test]
    fn rule014_library_must_be_the_last_token() {
        let d = Rule014Dir::new("last", "name=foo companion lib/good.so trailing\n");
        assert!(d.open("lib/good.so").is_none());
    }

    #[test]
    fn rule014_disable_or_remove_file_blocks_even_a_declared_library() {
        let d = Rule014Dir::new("flags", "name=foo companion lib/good.so\n");
        assert!(d.open("lib/good.so").is_some());
        std::fs::write(d.0.join("disable"), b"").unwrap();
        assert!(d.open("lib/good.so").is_none());
        std::fs::remove_file(d.0.join("disable")).unwrap();
        std::fs::write(d.0.join("remove"), b"").unwrap();
        assert!(d.open("lib/good.so").is_none());
    }

    #[test]
    fn rule014_missing_rules_file_or_missing_library_is_none() {
        let d = Rule014Dir::new("missing", "name=foo companion lib/gone.so\n");
        assert!(d.open("lib/gone.so").is_none());
        std::fs::remove_file(d.0.join("zn_modules.txt")).unwrap();
        assert!(d.open("lib/good.so").is_none());
    }

    #[test]
    fn rule014_symlink_resolving_outside_module_dir_is_none_but_inside_is_ok() {
        let d = Rule014Dir::new("symlink", "name=foo companion lib/out.so\nname=foo companion lib/in.so\n");
        let outside = std::env::temp_dir().join(format!("zrs-rule014-outside-{}.so", std::process::id()));
        std::fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, d.0.join("lib/out.so")).unwrap();
        std::os::unix::fs::symlink("good.so", d.0.join("lib/in.so")).unwrap();
        assert!(d.open("lib/out.so").is_none());
        let fd = d.open("lib/in.so").expect("symlink staying inside the module dir is accepted");
        let target = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        assert_eq!(target, std::fs::canonicalize(d.0.join("lib/good.so")).unwrap());
        let _ = std::fs::remove_file(&outside);
    }

    #[test]
    fn rule014_lib_rel_rejections_and_dotdot_substring_ok() {
        assert!(!lib_rel_ok(""));
        assert!(!lib_rel_ok("/x.so"));
        assert!(!lib_rel_ok("a/../b.so"));
        assert!(!lib_rel_ok(".."));
        assert!(lib_rel_ok("lib/a..b.so"));
        assert!(lib_rel_ok("a.so"));
        let d = Rule014Dir::new("rel", "name=foo companion /x.so\nname=foo companion a/../lib/good.so\n");
        assert!(d.open("/x.so").is_none());
        assert!(d.open("a/../lib/good.so").is_none());
    }

    #[test]
    fn rule014_leading_whitespace_and_tabs_are_accepted() {
        let d = Rule014Dir::new("ws", "   \tname=foo\tcompanion\tlib/good.so\r\n");
        assert!(d.open("lib/good.so").is_some());
    }

    // ---- RULE-020 (agreed subset only): shared fixture with the C parser ----

    const ZN_CASES: &str = include_str!("../../loader/tests/fixtures/zn_modules_cases.txt");

    fn unescape_fixture(s: &str) -> String {
        s.replace("\\t", "\t").replace("\\n", "\n").replace("\\r", "\r")
    }

    /// Rust verdict on a one-line zn_modules.txt: does open_verified_zn_lib_exact accept the
    /// line's last token? (A temp module dir holds the line and the library file.)
    fn rust_accepts(idx: usize, input: &str) -> bool {
        let lib = input.split_whitespace().last().unwrap_or("");
        let dir = std::env::temp_dir().join(format!("zrs-rule020-{}-{idx}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("zn_modules.txt"), format!("{input}\n")).unwrap();
        if lib_rel_ok(lib) {
            let p = dir.join(lib);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"elf").unwrap();
        }
        let r = open_verified_zn_lib_exact(dir.to_str().unwrap(), lib).is_some();
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    #[test]
    fn rule020_shared_fixture_rust_side() {
        let mut executed = 0;
        let mut divergent = 0;
        let mut in_divergent = false;
        for (idx, raw) in ZN_CASES.lines().enumerate() {
            if raw.is_empty() {
                continue;
            }
            if raw.starts_with('#') {
                in_divergent |= raw.starts_with("# DIVERGENT");
                continue;
            }
            let fields: Vec<&str> = raw.split(" | ").collect();
            assert!(fields.len() >= 3, "malformed fixture line: {raw}");
            let input = unescape_fixture(fields[0]);
            let kind = fields[1];
            let got = rust_accepts(idx, &input);
            if in_divergent {
                assert_eq!(fields.len(), 4, "divergent line needs a rust= column: {raw}");
                let want = match fields[3] {
                    "rust=accept" => true,
                    "rust=reject" => false,
                    other => panic!("bad rust column {other:?} in: {raw}"),
                };
                assert_eq!(got, want, "RULE-020 divergent line, Rust side: {raw}");
                // Divergence is real: the C verdict (kind != invalid) is the opposite of Rust's.
                assert_ne!(got, kind != "invalid", "line is not actually divergent: {raw}");
                divergent += 1;
            } else {
                assert_eq!(got, kind != "invalid", "RULE-020 agreed line, Rust side: {raw}");
            }
            executed += 1;
        }
        println!("equivalence cases executed: {executed} (Rust side; {divergent} divergent)");
        assert!(executed >= 20, "only {executed} fixture cases executed");
        assert!(divergent >= 1);
    }


    // ---- Phase 2: RULE-013/015/016/018 fixes and SEC-015 ----

    fn string_payload(s: &[u8]) -> Vec<u8> {
        let mut p = s.len().to_ne_bytes().to_vec();
        p.extend_from_slice(s);
        p
    }

    /// Run `f(server_fd)` against a client that sent `payload` and then closed its write side;
    /// return every byte the server replied.
    fn with_client(payload: &[u8], f: impl FnOnce(RawFd)) -> Vec<u8> {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        let (srv, mut cli) = UnixStream::pair().unwrap();
        cli.write_all(payload).unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        f(srv.as_raw_fd());
        // Keep `srv` open (closing it with unread input would reset the connection) and collect
        // what was replied until nothing more arrives.
        cli.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        let mut out = Vec::new();
        let mut b = [0u8; 16];
        while let Ok(n) = cli.read(&mut b) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&b[..n]);
        }
        drop(srv);
        out
    }

    #[test]
    fn rule013_015_016_018_one_module_id_rule() {
        for bad in ["", ".", "a/b", "../x", "x/..", "a..b", ".."] {
            assert!(!valid_module_id(bad), "{bad:?} must be rejected");
        }
        for ok in ["mod_a", "zygisk_lsposed", "a.b", "x-1"] {
            assert!(valid_module_id(ok), "{ok:?} must be accepted");
        }
    }

    #[test]
    fn rule013_018_failed_read_replies_zero() {
        // Oversized string (longer than the 4-byte buffer) and a truncated payload both get a 0.
        let big = string_payload(b"abcdefgh");
        assert_eq!(with_client(&big, |fd| assert!(read_string_or_reject(fd, &mut [0u8; 4]).is_none())), vec![0]);
        let mut trunc = 8usize.to_ne_bytes().to_vec();
        trunc.extend_from_slice(b"ab");
        assert_eq!(with_client(&trunc, |fd| assert!(read_string_or_reject(fd, &mut [0u8; 16]).is_none())), vec![0]);
        assert_eq!(with_client(&[], |fd| assert!(read_string_or_reject(fd, &mut [0u8; 16]).is_none())), vec![0]);
        // A good read writes nothing.
        let ok = string_payload(b"mod_a");
        assert_eq!(with_client(&ok, |fd| assert_eq!(read_string_or_reject(fd, &mut [0u8; 16]), Some(5))), Vec::<u8>::new());
    }

    #[test]
    fn rule015_decide_socket_validates_id_for_everyone() {
        let root = Cred { pid: 5000, uid: 0, gid: 0 };
        let sys = Cred { pid: 5000, uid: 1000, gid: 0 };
        let yes = |_: i32, _: &str| true;
        let no = |_: i32, _: &str| false;
        for bad in ["", ".", "a/b", "a..b"] {
            assert_eq!(decide_socket(root, bad, yes), Err("id"), "root with {bad:?}");
            assert_eq!(decide_socket(sys, bad, yes), Err("id"), "system uid with {bad:?}");
        }
        assert_eq!(decide_socket(root, "mod_a", no), Ok(()), "root needs no registration");
        assert_eq!(decide_socket(sys, "mod_a", yes), Ok(()));
        assert_eq!(decide_socket(sys, "mod_b", |_, id| id == "mod_a"), Err("not registered"));
    }

    fn register_payload(pid: u32, id: &[u8]) -> Vec<u8> {
        let mut p = pid.to_ne_bytes().to_vec();
        p.extend_from_slice(&string_payload(id));
        p
    }

    #[test]
    fn rule016_reply_is_one_only_when_registered() {
        let mut got = None;
        let r = with_client(&register_payload(5000, b"mod_a"), |fd| {
            register_channel_as(fd, Some(0), |pid, id| { got = Some((pid, id)); true })
        });
        assert_eq!(r, vec![1]);
        assert_eq!(got, Some((5000, "mod_a".to_string())));
        // Registration skipped (process gone / table full): reply 0, not 1.
        let r = with_client(&register_payload(5000, b"mod_a"), |fd| register_channel_as(fd, Some(0), |_, _| false));
        assert_eq!(r, vec![0]);
    }

    #[test]
    fn rule016_rejections_reply_zero_and_do_not_register() {
        let mut called = false;
        let mut run = |uid: Option<u32>, payload: Vec<u8>| {
            with_client(&payload, |fd| register_channel_as(fd, uid, |_, _| { called = true; true }))
        };
        assert_eq!(run(Some(10123), register_payload(5000, b"mod_a")), vec![0], "non-root");
        assert_eq!(run(None, register_payload(5000, b"mod_a")), vec![0], "no peer credentials");
        assert_eq!(run(Some(0), register_payload(1, b"mod_a")), vec![0], "pid 1");
        assert_eq!(run(Some(0), register_payload(0x8000_0000, b"mod_a")), vec![0], "pid above i32::MAX");
        assert_eq!(run(Some(0), register_payload(5000, b"a..b")), vec![0], "id with ..");
        assert_eq!(run(Some(0), register_payload(5000, b"")), vec![0], "empty id");
        assert_eq!(run(Some(0), vec![1, 2]), vec![0], "truncated pid");
        assert_eq!(run(Some(0), 5000u32.to_ne_bytes().to_vec()), vec![0], "missing id");
        assert!(!called, "no rejected request may reach the registry");
    }

    #[test]
    fn sec015_connect_requires_tree_registered_for_the_same_module() {
        let desc = |_: i32, _: i32| true;
        let has = |pid: i32, id: &str| pid == 5000 && id == "mod_a";
        assert_eq!(decide_connect("mod_a", "znt.app.5001.3", rule025_cred(0, 5000), has, desc), Ok(5001));
        assert_eq!(decide_connect("mod_b", "znt.app.5001.3", rule025_cred(0, 5000), has, desc), Err("caller"));
        for bad in ["", ".", "a/b", "a..b"] {
            assert_eq!(decide_connect(bad, "znt.app.5001.3", rule025_cred(0, 5000), has, desc), Err("id"));
        }
    }

    #[test]
    fn rule018_connect_read_failure_replies_zero() {
        // Id longer than the 256-byte buffer.
        let r = with_client(&string_payload(&[b'a'; 300]), |fd| companion_connect(fd, |_, _| true));
        assert_eq!(r, vec![0]);
        // Valid id, name longer than the 108-byte buffer.
        let mut p = string_payload(b"mod_a");
        p.extend_from_slice(&string_payload(&[b'z'; 200]));
        assert_eq!(with_client(&p, |fd| companion_connect(fd, |_, _| true)), vec![0]);
    }


    // ---- Phase 4: RULE-020 library confined to the module directory ----

    #[test]
    fn rule020_library_must_resolve_inside_the_module_dir() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("zrs-rule020-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let m = base.join("mod");
        std::fs::create_dir_all(m.join("lib")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(m.join("lib/real.so"), b"x").unwrap();
        std::fs::write(base.join("outside/secret.so"), b"s").unwrap();
        symlink("real.so", m.join("lib/inlink.so")).unwrap();
        symlink(base.join("outside/secret.so"), m.join("lib/abs.so")).unwrap();
        symlink("../../outside/secret.so", m.join("lib/up.so")).unwrap();
        std::fs::write(
            m.join("zn_modules.txt"),
            "name=zz companion lib/real.so\nname=zz companion lib/inlink.so\nname=zz companion lib/abs.so\nname=zz companion lib/up.so\n",
        )
        .unwrap();
        let d = m.to_str().unwrap();
        assert!(open_verified_zn_lib_exact(d, "lib/real.so").is_some());
        assert!(open_verified_zn_lib_exact(d, "lib/inlink.so").is_some(), "in-tree link is allowed");
        assert!(open_verified_zn_lib_exact(d, "lib/abs.so").is_none(), "absolute link out of the module");
        assert!(open_verified_zn_lib_exact(d, "lib/up.so").is_none(), "relative link out of the module");

        // A zn_modules.txt that links out of the module is not read.
        let n = base.join("mod2");
        std::fs::create_dir_all(n.join("lib")).unwrap();
        std::fs::write(n.join("lib/a.so"), b"x").unwrap();
        std::fs::write(base.join("outside/rules.txt"), "name=zz companion lib/a.so\n").unwrap();
        symlink("../outside/rules.txt", n.join("zn_modules.txt")).unwrap();
        assert!(open_verified_zn_lib_exact(n.to_str().unwrap(), "lib/a.so").is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn rule020_header_is_validated_like_the_c_parser() {
        for ok in ["name=artd", "path=/system/bin/x", "name=a.b", "name=artd=x"] {
            assert!(decl_header_ok(ok), "{ok}");
        }
        for bad in ["name=a/b", "name=", "path=relative", "path=", "pkg=x", "NAME=artd", "artd", ""] {
            assert!(!decl_header_ok(bad), "{bad}");
        }
    }

    use crate::sys::getuid as libc_getuid;
}
