//! Legacy Zygisk module list & companion lifecycle in Rust.
//!
//! Replaces `struct Context`, `load_modules`, `free_modules`, `g_legacy_comp_lock`,
//! `legacy_spawn_worker`, and the `GetInfo` / `ReadModules` / `RequestCompanionSocket` /
//! `GetModuleDir` / `RemoveModule` / `ZygoteRestart` module handling in `zygiskd.c`.

use crate::companions::send_fd;
use crate::framing::{read_exact, write_all, write_string};
use crate::sys::{fcntl, poll, PollFd};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::Path;

const F_DUPFD_CLOEXEC: i32 = 1030;
const POLLIN: i16 = 0x001;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLLNVAL: i16 = 0x020;

/// Callback: spawn a legacy Zygisk companion for `name` with borrowed `lib_fd`.
/// Returns owned `daemon_fd` (>= 0), `-2` if module has no companion entry, or `-1` on error.
pub type LegacySpawnCb = fn(name: &str, lib_fd: RawFd) -> i32;

pub enum CompanionState {
    NotStarted,
    Starting(Vec<OwnedFd>),
    Running(OwnedFd),
    NoEntry,
}

pub struct Module {
    pub name: String,
    pub lib_fd: OwnedFd,
    pub companion: CompanionState,
}

pub struct ModuleList {
    entries: Vec<Module>,
    generation: u64,
}

fn dup_cloexec(fd: RawFd) -> Option<OwnedFd> {
    // SAFETY: fcntl(F_DUPFD_CLOEXEC) returns a new owned fd or -1.
    let dup = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) };
    (dup >= 0).then(|| unsafe { OwnedFd::from_raw_fd(dup) })
}

fn socket_alive(fd: RawFd) -> bool {
    let mut pfd = PollFd { fd, events: POLLIN, revents: 0 };
    loop {
        // SAFETY: pfd points at a valid PollFd.
        let r = unsafe { poll(&raw mut pfd, 1, 0) };
        if r == -1 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        return (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0;
    }
}

impl ModuleList {
    pub const fn new() -> Self {
        ModuleList { entries: Vec::new(), generation: 0 }
    }

    pub fn load(&mut self, modules_dir: &str, arch: &str) {
        self.entries.clear();
        let Ok(read_dir) = fs::read_dir(modules_dir) else { return };

        for entry in read_dir.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else { continue };
            if name == "rezygisk" || name == crate::paths::MODULE_ID {
                continue;
            }

            let base = Path::new(modules_dir).join(&name);
            if base.join("disable").exists() || base.join("remove").exists() {
                continue;
            }

            let so_path = base.join("zygisk").join(format!("{arch}.so"));
            let Ok(file) = File::open(&so_path) else { continue };
            // File::open sets O_CLOEXEC on Unix in Rust std.
            let lib_fd = unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) };
            self.entries.push(Module {
                name,
                lib_fd,
                companion: CompanionState::NotStarted,
            });
        }
        self.entries.sort_by(|a, b| a.name.cmp(&b.name));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|m| m.name.clone()).collect()
    }

    /// Forget every legacy companion after a zygote restart (RULE-039): running ones are closed and
    /// ones still starting lose their waiters, so the new zygote starts from a clean state.
    /// `NoEntry` is a fact about the module (it has no companion code) and is kept.
    pub fn close_all_companions(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        for m in &mut self.entries {
            if matches!(m.companion, CompanionState::Running(_) | CompanionState::Starting(_)) {
                m.companion = CompanionState::NotStarted;
            }
        }
    }

    pub fn remove(&mut self, index: usize) -> bool {
        if index >= self.entries.len() {
            return false;
        }
        self.entries.remove(index);
        true
    }

    pub fn name_at(&self, index: usize) -> Option<&str> {
        self.entries.get(index).map(|m| m.name.as_str())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn read_usize(fd: RawFd) -> Option<usize> {
    let mut b = [0u8; std::mem::size_of::<usize>()];
    read_exact(fd, &mut b).ok()?;
    Some(usize::from_ne_bytes(b))
}

/// Write `modules_len` + each module's name (for `GetInfo`).
pub fn write_info_names(client: RawFd) -> bool {
    let names = crate::with_modules(|m| m.names());
    if write_all(client, &names.len().to_ne_bytes()).is_err() {
        return false;
    }
    for name in &names {
        if write_string(client, name.as_bytes()).is_err() {
            return false;
        }
    }
    true
}

/// Write `modules_len` + each module's `.so` path (for `ReadModules`).
pub fn write_read_modules(client: RawFd, modules_dir: &str, arch: &str) -> bool {
    let names = crate::with_modules(|m| m.names());
    if write_all(client, &names.len().to_ne_bytes()).is_err() {
        return false;
    }
    for name in &names {
        let path = format!("{modules_dir}/{name}/zygisk/{arch}.so");
        if write_string(client, path.as_bytes()).is_err() {
            return false;
        }
    }
    true
}

/// Handle `GetModuleDir`: reads `index`, opens `/data/adb/modules/<name>` (`O_CLOEXEC`),
/// and sends the directory fd over `SCM_RIGHTS`.
pub fn handle_get_module_dir(client: RawFd, modules_dir: &str) {
    let Some(index) = read_usize(client) else { return };
    let name = crate::with_modules(|m| m.name_at(index).map(str::to_owned));
    let Some(name) = name else {
        let _ = write_all(client, &[0]);
        return;
    };

    let dir_path = format!("{modules_dir}/{name}");
    let Ok(dir) = File::open(&dir_path) else {
        let _ = write_all(client, &[0]);
        return;
    };
    let _ = send_fd(client, dir.as_raw_fd());
}

/// Handle `RemoveModule`: reads `index`, removes module (closing fds), replies `1` or `0`.
pub fn handle_remove_module(client: RawFd) {
    let Some(index) = read_usize(client) else { return };
    let ok = crate::with_modules(|m| m.remove(index));
    let _ = write_all(client, &[if ok { 1 } else { 0 }]);
}

/// Handle `RequestCompanionSocket`: fast-path sends `client` to running companion;
/// slow-path spawns the companion on a detached worker thread so the accept loop never stalls.
pub fn handle_request_companion(client: RawFd, spawn: LegacySpawnCb) {
    let Some(index) = read_usize(client) else { return };

    enum Action {
        Done,
        ReplyZero,
        Spawn { name: String, lib_fd: OwnedFd, start_gen: u64 },
    }

    let action = crate::with_modules(|list| {
        let Some(m) = list.entries.get_mut(index) else {
            return Action::ReplyZero;
        };

        if let CompanionState::Running(ref cfd) = m.companion
            && !socket_alive(cfd.as_raw_fd()) {
                m.companion = CompanionState::NotStarted;
            }

        match m.companion {
            CompanionState::Running(ref cfd) => {
                crate::serve::set_timeouts(client, 0);
                match send_fd(cfd.as_raw_fd(), client) {
                    Ok(()) => Action::Done,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Action::ReplyZero,
                    Err(_) => {
                        m.companion = CompanionState::NotStarted;
                        Action::ReplyZero
                    }
                }
            }
            CompanionState::NoEntry => Action::ReplyZero,
            CompanionState::Starting(ref mut waiters) => {
                let Some(reply_fd) = dup_cloexec(client) else {
                    return Action::ReplyZero;
                };
                if waiters.len() < 64 {
                    waiters.push(reply_fd);
                    Action::Done
                } else {
                    Action::ReplyZero
                }
            }
            CompanionState::NotStarted => {
                let (Some(reply_fd), Some(lib_fd)) = (dup_cloexec(client), dup_cloexec(m.lib_fd.as_raw_fd())) else {
                    return Action::ReplyZero;
                };
                m.companion = CompanionState::Starting(vec![reply_fd]);
                Action::Spawn { name: m.name.clone(), lib_fd, start_gen: list.generation }
            }
        }
    });

    match action {
        Action::Done => {}
        Action::ReplyZero => {
            let _ = write_all(client, &[0]);
        }
        Action::Spawn { name, lib_fd, start_gen } => {
            let name_for_err = name.clone();
            let res = std::thread::Builder::new().spawn(move || {
                let cfd = spawn(&name, lib_fd.as_raw_fd());

                let failed_waiters: Vec<OwnedFd> = crate::with_modules(|list| {
                    if list.generation != start_gen {
                        if cfd >= 0 {
                            drop(unsafe { OwnedFd::from_raw_fd(cfd) });
                        }
                        return Vec::new();
                    }
                    let Some(m) = list.entries.iter_mut().find(|e| e.name == name) else {
                        if cfd >= 0 {
                            drop(unsafe { OwnedFd::from_raw_fd(cfd) });
                        }
                        return Vec::new();
                    };

                    let waiters = match std::mem::replace(&mut m.companion, CompanionState::NotStarted) {
                        CompanionState::Starting(w) => w,
                        other => {
                            m.companion = other;
                            Vec::new()
                        }
                    };

                    if let CompanionState::Running(ref existing) = m.companion {
                        if socket_alive(existing.as_raw_fd()) {
                            if cfd >= 0 {
                                drop(unsafe { OwnedFd::from_raw_fd(cfd) });
                            }
                        } else {
                            m.companion = if cfd >= 0 {
                                CompanionState::Running(unsafe { OwnedFd::from_raw_fd(cfd) })
                            } else if cfd == -2 {
                                CompanionState::NoEntry
                            } else {
                                CompanionState::NotStarted
                            };
                        }
                    } else {
                        m.companion = if cfd >= 0 {
                            CompanionState::Running(unsafe { OwnedFd::from_raw_fd(cfd) })
                        } else if cfd == -2 {
                            CompanionState::NoEntry
                        } else {
                            CompanionState::NotStarted
                        };
                    }

                    let mut failed = Vec::new();
                    if let CompanionState::Running(ref sock) = m.companion {
                        let mut alive = true;
                        for wfd in waiters {
                            if alive {
                                crate::serve::set_timeouts(wfd.as_raw_fd(), 0);
                                match send_fd(sock.as_raw_fd(), wfd.as_raw_fd()) {
                                    Ok(()) => continue,
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                    Err(_) => alive = false,
                                }
                            }
                            failed.push(wfd);
                        }
                        if !alive {
                            m.companion = CompanionState::NotStarted;
                        }
                    } else {
                        failed = waiters;
                    }
                    failed
                });

                for wfd in failed_waiters {
                    let _ = write_all(wfd.as_raw_fd(), &[0]);
                }
            });

            if let Ok(handle) = res {
                crate::track_worker(handle);
            } else {
                let waiters = crate::with_modules(|list| {
                    if list.generation != start_gen {
                        return Vec::new();
                    }
                    if let Some(m) = list.entries.iter_mut().find(|e| e.name == name_for_err)
                        && let CompanionState::Starting(w) =
                            std::mem::replace(&mut m.companion, CompanionState::NotStarted)
                        {
                            return w;
                        }
                    Vec::new()
                });
                for wfd in waiters {
                    let _ = write_all(wfd.as_raw_fd(), &[0]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_skips_self_disabled_and_missing_so() {
        let dir = std::env::temp_dir().join(format!("zrs-mods-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("z_mod/zygisk")).unwrap();
        fs::write(dir.join("z_mod/zygisk/arm64-v8a.so"), b"elf").unwrap();
        fs::create_dir_all(dir.join("a_mod/zygisk")).unwrap();
        fs::write(dir.join("a_mod/zygisk/arm64-v8a.so"), b"elf").unwrap();

        fs::create_dir_all(dir.join("disabled_mod/zygisk")).unwrap();
        fs::write(dir.join("disabled_mod/zygisk/arm64-v8a.so"), b"elf").unwrap();
        fs::write(dir.join("disabled_mod/disable"), b"").unwrap();

        fs::create_dir_all(dir.join("removed_mod/zygisk")).unwrap();
        fs::write(dir.join("removed_mod/zygisk/arm64-v8a.so"), b"elf").unwrap();
        fs::write(dir.join("removed_mod/remove"), b"").unwrap();

        fs::create_dir_all(dir.join("rezygisk-zn/zygisk")).unwrap();
        fs::write(dir.join("rezygisk-zn/zygisk/arm64-v8a.so"), b"elf").unwrap();

        fs::create_dir_all(dir.join("no_so_mod")).unwrap();

        let mut list = ModuleList::new();
        list.load(dir.to_str().unwrap(), "arm64-v8a");
        assert_eq!(list.names(), vec!["a_mod", "z_mod"]);
        assert!(list.remove(0));
        assert!(list.remove(0));
        assert!(!list.remove(0));
        assert!(list.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_alive_detects_closed_peer() {
        use std::os::unix::net::UnixStream;
        let (a, b) = UnixStream::pair().unwrap();
        assert!(socket_alive(a.as_raw_fd()));
        drop(b);
        assert!(!socket_alive(a.as_raw_fd()));
    }

    #[test]
    fn rule039_zygote_restart_resets_running_and_starting_companions() {
        use std::os::unix::net::UnixStream;
        let pair = || UnixStream::pair().unwrap().0;
        let mut list = ModuleList::new();
        for (name, state) in [
            ("running", CompanionState::Running(OwnedFd::from(pair()))),
            ("starting", CompanionState::Starting(vec![OwnedFd::from(pair())])),
            ("idle", CompanionState::NotStarted),
            ("none", CompanionState::NoEntry),
        ] {
            let lib_fd = OwnedFd::from(UnixStream::pair().unwrap().0);
            list.entries.push(Module { name: name.into(), lib_fd, companion: state });
        }
        list.close_all_companions();
        let st: Vec<_> = list.entries.iter().map(|m| matches!(m.companion, CompanionState::NotStarted)).collect();
        assert_eq!(st, vec![true, true, true, false]);
        assert!(matches!(list.entries[3].companion, CompanionState::NoEntry));
    }
}
