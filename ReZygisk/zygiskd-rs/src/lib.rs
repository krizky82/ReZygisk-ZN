//! Pure-Rust ReZygisk + ZN daemon (`zygiskd`).
//! Dependency-free; all state, framing, registry, mountinfo, companions, and handlers live here.

#![allow(clippy::new_without_default, clippy::chunks_exact_to_as_chunks)]

#[macro_use]
pub mod paths;
pub mod companion_runner;
pub mod companions;
pub mod daemon_main;
pub mod diag;
pub mod framing;
pub mod modules;
pub mod mountinfo;
pub mod procfs;
pub mod registry;
pub mod root_impl;
pub mod serve;
pub(crate) mod sys;
pub mod zn_handlers;

use companions::{Companions, SendResult, ZnLibs};
use procfs::Proc;
use registry::Registry;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Build stamp supplied by the zygiskd Makefile. Kept in the stripped binary so
/// packaging can verify the daemon matches the rest of the native artifacts.
pub const ZKSU_VERSION: &str = match option_env!("ZKSU_VERSION") {
    Some(v) => v,
    None => "unknown",
};

static REGISTRY: Mutex<Registry> = Mutex::new(Registry::new());
static COMPANIONS: Mutex<Companions> = Mutex::new(Companions::new());
static ZN_SPAWN: Mutex<ZnLibs> = Mutex::new(ZnLibs::new());
static MODULES: Mutex<modules::ModuleList> = Mutex::new(modules::ModuleList::new());

/// Short-lived workers that mutate daemon-global state. Long-lived companion
/// callbacks (companion_runner.rs) are deliberately NOT tracked: joining them
/// would stall shutdown for the entire life of a companion process.
static SHORT_WORKERS: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());

/// Track a detached worker so shutdown can let it finish before global state is
/// torn down. Finished handles are reaped here to keep the registry bounded.
pub(crate) fn track_worker(handle: JoinHandle<()>) {
    let mut g = SHORT_WORKERS.lock().unwrap_or_else(|p| p.into_inner());
    g.retain(|h| !h.is_finished());
    g.push(handle);
}

/// Join already-finished workers, polling up to `timeout` for the rest. Handles
/// still running at the deadline are detached (they end with the process), so
/// shutdown can never hang on a stuck worker.
pub(crate) fn join_workers_before_shutdown(timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        {
            let mut g = SHORT_WORKERS.lock().unwrap_or_else(|p| p.into_inner());
            let mut i = 0;
            while i < g.len() {
                if g[i].is_finished() {
                    let h = g.swap_remove(i);
                    let _ = h.join();
                } else {
                    i += 1;
                }
            }
            if g.is_empty() {
                return;
            }
            if Instant::now() >= deadline {
                g.clear();
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn with_registry<R>(f: impl FnOnce(&mut Registry) -> R) -> R {
    let mut g = REGISTRY.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut g)
}

/// Record an injected ZN target (`pid` plus its start time, so pid reuse is detected).
pub(crate) fn register_target(pid: i32, id: String) -> bool {
    let start = procfs::Real.starttime(pid);
    with_registry(|r| r.register_snapshot(pid, &id, start, &procfs::Real))
}

/// True if `pid` is, or descends (<= 8 hops) from, a live registered target.
pub(crate) fn pid_in_target_tree(pid: i32) -> bool {
    // Clone the small table under the lock, then do the /proc walks outside it so a slow
    // target-tree lookup cannot serialize companion starts and registrations.
    let snapshot = with_registry(|r| r.clone());
    snapshot.in_target_tree(pid, &procfs::Real)
}

/// True if `pid` or one of its ancestors (<= 8 hops) is a live target registered for `id`.
pub(crate) fn target_has_id(pid: i32, id: &str) -> bool {
    let snapshot = with_registry(|r| r.clone());
    snapshot.in_target_tree_for_id(pid, id, &procfs::Real)
}

pub(crate) fn with_modules<R>(f: impl FnOnce(&mut modules::ModuleList) -> R) -> R {
    let mut g = MODULES.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut g)
}

pub(crate) fn with_zn_spawn<R>(f: impl FnOnce(&mut ZnLibs) -> R) -> R {
    let mut g = ZN_SPAWN.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut g)
}

pub(crate) fn companion_contains(id: &str) -> bool {
    COMPANIONS.lock().unwrap_or_else(|p| p.into_inner()).contains(id)
}

pub(crate) fn companion_register(id: &str, fd: OwnedFd) -> bool {
    COMPANIONS.lock().unwrap_or_else(|p| p.into_inner()).register(id, fd)
}

pub(crate) fn companion_send_once_flagged(id: &str, fd: RawFd, flag: u8) -> SendResult {
    COMPANIONS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .send(id, fd, &|s, f| companions::send_fd_with_flag(s, f, flag))
}

/// Close every companion control socket and remembered library fd.
pub(crate) fn companion_clear() {
    COMPANIONS.lock().unwrap_or_else(|p| p.into_inner()).clear();
    ZN_SPAWN.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

#[cfg(test)]
mod restart_tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn rule039_restart_clears_zn_companions() {
        let fd = OwnedFd::from(UnixStream::pair().unwrap().0);
        assert!(super::companion_register("rule039-zn-mod", fd));
        assert!(super::companion_contains("rule039-zn-mod"));
        super::companion_clear(); // what ZygoteRestart now calls
        assert!(!super::companion_contains("rule039-zn-mod"));
    }
}
