//! Legacy Zygisk & ZN companion child entry points + fork/exec spawner.
//! Pure-Rust port of `companion.c`, `zn_companion.c`, and `spawn_companion_common`.

use crate::companions::send_fd;
use crate::framing::{read_exact, read_fd, read_fd_with_flag, read_string, write_all, write_string};
use crate::serve::{set_snd_timeout, set_timeouts};
use std::ffi::{c_int, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

const RTLD_NOW: c_int = 2;
const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;
const SOCK_CLOEXEC: c_int = 0o2000000;
const F_SETFD: c_int = 2;
const POLLIN: i16 = 0x001;
const SIGPIPE: c_int = 13;
const SIG_IGN: usize = 1;
const ZN_MAX_CLIENT_THREADS: i32 = 64;

const ZYGISKD_PATH: &str = concat!(module_dir!(), "/bin/zygiskd64");

use crate::sys::{
    _exit, close, dlclose, dlopen, dlsym, dup2, execv, fcntl, fork, open, poll, signal,
    socketpair, waitpid, PollFd,
};

#[repr(C)]
struct ZygiskNextCompanionModule {
    api_version: c_int,
    on_companion_loaded: Option<extern "C" fn()>,
    on_module_connected: Option<extern "C" fn(c_int)>,
}

type LegacyCompanionEntry = extern "C" fn(c_int);

const O_WRONLY: c_int = 1;
const O_CLOEXEC: c_int = 0o2000000;

const LEGACY_MAX_CLIENT_THREADS: i32 = 64;

static ZN_CLIENT_THREADS: AtomicI32 = AtomicI32::new(0);
static LEGACY_CLIENT_THREADS: AtomicI32 = AtomicI32::new(0);

fn poll_alive(fd: RawFd) -> bool {
    let mut pfd = PollFd { fd, events: POLLIN, revents: 0 };
    loop {
        let r = unsafe { poll(&raw mut pfd, 1, -1) };
        if r == -1 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        return (pfd.revents & POLLIN) != 0 || (pfd.revents & !POLLIN) == 0;
    }
}

fn fstat_dev_ino(fd: RawFd) -> Option<(u64, u64)> {
    // Use std::fs::File borrowed via ManuallyDrop so we don't close `fd`.
    use std::mem::ManuallyDrop;
    use std::os::unix::fs::MetadataExt;
    let f = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let meta = f.metadata().ok()?;
    Some((meta.dev(), meta.ino()))
}

fn safe_close_if_same(fd: RawFd, before: Option<(u64, u64)>) {
    if let (Some(b), Some(a)) = (before, fstat_dev_ino(fd))
        && a == b {
            unsafe { close(fd) };
        }
}

fn open_companion_lib(fd: RawFd) -> Option<*mut std::ffi::c_void> {
    let mut name_buf = [0u8; 257];
    read_string(fd, &mut name_buf).ok()?;
    let lib_fd = read_fd(fd).ok()?;
    let path = CString::new(format!("/proc/self/fd/{lib_fd}")).unwrap();
    let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW) };
    unsafe { close(lib_fd) };
    if handle.is_null() {
        let _ = write_all(fd, &[0]);
        return None;
    }
    Some(handle)
}

fn run_companion_loop(
    fd: RawFd,
    counter: &'static AtomicI32,
    max_threads: i32,
    mut recv: impl FnMut(RawFd) -> Option<(RawFd, u8)>,
    on_client: Option<unsafe extern "C" fn(c_int)>,
) {
    while poll_alive(fd) {
        let Some((client_fd, flag)) = recv(fd) else { break };
        let Some(cb) = on_client else {
            if flag == 1 {
                let _ = write_all(client_fd, &[0]);
            }
            unsafe { close(client_fd) };
            continue;
        };
        if counter.fetch_add(1, Ordering::Relaxed) >= max_threads {
            counter.fetch_sub(1, Ordering::Relaxed);
            if flag == 1 {
                let _ = write_all(client_fd, &[0]);
            }
            unsafe { close(client_fd) };
            continue;
        }
        if flag == 1 && write_all(client_fd, &[1]).is_err() {
            counter.fetch_sub(1, Ordering::Relaxed);
            unsafe { close(client_fd) };
            continue;
        }
        let spawned = thread::Builder::new().spawn(move || {
            let st0 = fstat_dev_ino(client_fd);
            unsafe { cb(client_fd) };
            safe_close_if_same(client_fd, st0);
            counter.fetch_sub(1, Ordering::Relaxed);
        });
        if spawned.is_err() {
            counter.fetch_sub(1, Ordering::Relaxed);
            unsafe { close(client_fd) };
        }
    }
}

/// Entry point for `zygiskd companion <fd>`.
pub fn legacy_companion_entry(fd: RawFd) {
    let _guard = unsafe { OwnedFd::from_raw_fd(fd) };
    unsafe { signal(SIGPIPE, SIG_IGN) };

    let Some(handle) = open_companion_lib(fd) else { return };
    let sym = unsafe { dlsym(handle, c"zygisk_companion_entry".as_ptr()) };
    if sym.is_null() {
        unsafe { dlclose(handle) };
        let _ = write_all(fd, &[0]);
        return;
    }
    let entry: LegacyCompanionEntry = unsafe { std::mem::transmute(sym) };
    if write_all(fd, &[1]).is_err() {
        return;
    }

    run_companion_loop(
        fd,
        &LEGACY_CLIENT_THREADS,
        LEGACY_MAX_CLIENT_THREADS,
        |f| read_fd(f).ok().map(|c| (c, 1)),
        Some(unsafe { std::mem::transmute::<LegacyCompanionEntry, unsafe extern "C" fn(c_int)>(entry) }),
    );
}

/// Entry point for `zygiskd zn-companion <fd>`.
pub fn zn_companion_entry(fd: RawFd) {
    let _guard = unsafe { OwnedFd::from_raw_fd(fd) };
    unsafe { signal(SIGPIPE, SIG_IGN) };

    let Some(handle) = open_companion_lib(fd) else { return };
    let sym = unsafe { dlsym(handle, c"zn_companion_module".as_ptr()) };
    let module = sym as *const ZygiskNextCompanionModule;
    if module.is_null() || unsafe { (*module).on_companion_loaded.is_none() } {
        unsafe { dlclose(handle) };
        let _ = write_all(fd, &[0]);
        return;
    }
    if write_all(fd, &[1]).is_err() {
        return;
    }
    if let Some(loaded) = unsafe { (*module).on_companion_loaded } {
        loaded();
    }

    let on_connected: Option<unsafe extern "C" fn(c_int)> = unsafe { (*module).on_module_connected }
        .map(|cb| unsafe { std::mem::transmute::<extern "C" fn(c_int), unsafe extern "C" fn(c_int)>(cb) });
    run_companion_loop(
        fd,
        &ZN_CLIENT_THREADS,
        ZN_MAX_CLIENT_THREADS,
        |f| read_fd_with_flag(f).ok(),
        on_connected,
    );
}

/// Spawn a companion child (double-forked so init reaps it), send `name` + `lib_fd`,
/// and wait for its `1`/`0` handshake byte.
/// Returns `>= 0` (owned daemon fd) on success, `-2` if `allow_no_entry && response == 0`, or `-1`.
pub fn spawn_companion_common(
    proc_name: &str,
    mode: &str,
    name: &str,
    lib_fd: RawFd,
    allow_no_entry: bool,
) -> c_int {
    let mut sv = [-1; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, &raw mut sv) } != 0 {
        return -1;
    }
    let daemon_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let companion_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    let self_exe = std::fs::read_link("/proc/self/exe")
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .filter(|s| !s.ends_with(" (deleted)") && std::path::Path::new(s).exists())
        .unwrap_or_else(|| ZYGISKD_PATH.to_owned());
    let Ok(c_path) = CString::new(self_exe) else { return -1 };
    let Ok(c_proc) = CString::new(proc_name) else { return -1 };
    let Ok(c_mode) = CString::new(mode) else { return -1 };
    let Ok(c_fd) = CString::new(companion_fd.as_raw_fd().to_string()) else { return -1 };

    let pid = unsafe { fork() };
    if pid < 0 {
        return -1;
    }
    if pid == 0 {
        // Async-signal-safe child: clear CLOEXEC on companion_fd, double-fork & execv.
        unsafe {
            close(daemon_fd.as_raw_fd());
            if fcntl(companion_fd.as_raw_fd(), F_SETFD, 0) == -1 {
                _exit(1);
            }
            let grand = fork();
            if grand < 0 {
                _exit(1);
            }
            if grand == 0 {
                if companion_fd.as_raw_fd() != 1 {
                    let devnull = open(c"/dev/null".as_ptr(), O_WRONLY | O_CLOEXEC);
                    if devnull >= 0 {
                        dup2(devnull, 1);
                        if devnull != 1 {
                            close(devnull);
                        }
                    }
                }
                let argv = [c_proc.as_ptr(), c_mode.as_ptr(), c_fd.as_ptr(), std::ptr::null()];
                execv(c_path.as_ptr(), argv.as_ptr());
                _exit(1);
            }
            _exit(0);
        }
    }

    drop(companion_fd);

    let mut status: c_int = 0;
    loop {
        let w = unsafe { waitpid(pid, &raw mut status, 0) };
        if w == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if w == -1 || (status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0 {
            return -1;
        }
        break;
    }

    set_timeouts(daemon_fd.as_raw_fd(), 10);
    if write_string(daemon_fd.as_raw_fd(), name.as_bytes()).is_err()
        || send_fd(daemon_fd.as_raw_fd(), lib_fd).is_err()
    {
        return -1;
    }

    let mut resp = [0u8; 1];
    if read_exact(daemon_fd.as_raw_fd(), &mut resp).is_err() {
        return -1;
    }

    set_timeouts(daemon_fd.as_raw_fd(), 0);
    // Keep 5s send timeout so a wedged companion never stalls the daemon.
    set_snd_timeout(daemon_fd.as_raw_fd(), 5);

    if resp[0] == 1 {
        use std::os::fd::IntoRawFd;
        return daemon_fd.into_raw_fd();
    }
    if allow_no_entry && resp[0] == 0 {
        -2
    } else {
        -1
    }
}
