//! Table of running ZN companion processes: module id -> the daemon's end of the control
//! socketpair. Owns the fds (closed on removal / drop), prunes dead entries, never blocks.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

pub const MAX_COMPANIONS: usize = 32;
pub const MAX_ZN_LIBS: usize = 64;
pub const RESPAWN_MIN_INTERVAL: Duration = Duration::from_secs(5);

pub struct Companions {
    entries: Vec<(String, OwnedFd)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SendResult {
    /// fd handed to the companion.
    Sent,
    /// No companion with that id.
    NoSuchCompanion,
    /// Sending failed; a dead companion was pruned (fd closed).
    Pruned,
    /// Companion alive but its socket is full right now; entry kept.
    Busy,
}

impl Companions {
    pub const fn new() -> Self {
        Companions { entries: Vec::new() }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.entries.iter().any(|(i, _)| i == id)
    }

    /// Takes ownership of `fd`. Returns false (and closes `fd`) if `id` exists or the table is full.
    pub fn register(&mut self, id: &str, fd: OwnedFd) -> bool {
        if self.contains(id) || self.entries.len() >= MAX_COMPANIONS {
            return false; // `fd` dropped here -> closed
        }
        self.entries.push((id.to_owned(), fd));
        true
    }

    pub fn send(
        &mut self,
        id: &str,
        fd_to_send: RawFd,
        sender: &dyn Fn(RawFd, RawFd) -> io::Result<()>,
    ) -> SendResult {
        let Some(pos) = self.entries.iter().position(|(i, _)| i == id) else {
            return SendResult::NoSuchCompanion;
        };

        match sender(self.entries[pos].1.as_raw_fd(), fd_to_send) {
            Ok(()) => SendResult::Sent,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => SendResult::Busy,
            Err(_) => {
                self.entries.remove(pos); // OwnedFd dropped -> closed
                SendResult::Pruned
            }
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

struct ZnLibEntry {
    id: String,
    lib_fd: OwnedFd,
    last_spawn: Instant,
}

/// Remembered library fds for ZN companions so a crashed companion can be respawned
/// (rate-limited with a monotonic clock). Owns the fds and closes them on drop/clear.
pub struct ZnLibs {
    entries: Vec<ZnLibEntry>,
}

impl ZnLibs {
    pub const fn new() -> Self {
        ZnLibs { entries: Vec::new() }
    }

    pub fn remember(&mut self, id: &str, lib_fd: OwnedFd, now: Instant) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.lib_fd = lib_fd;
            e.last_spawn = now;
            return;
        }
        if self.entries.len() < MAX_ZN_LIBS {
            self.entries.push(ZnLibEntry { id: id.to_owned(), lib_fd, last_spawn: now });
        }
    }

    /// Check the rate limit and hand back a duplicated library fd. Callers must spawn outside
    /// the ZN_SPAWN lock; the original library entry and timestamp stay in the table.
    pub fn prepare_respawn(
        &mut self,
        id: &str,
        now: Instant,
        min_interval: Duration,
    ) -> Option<OwnedFd> {
        let e = self.entries.iter_mut().find(|e| e.id == id)?;
        if now.saturating_duration_since(e.last_spawn) < min_interval {
            return None;
        }
        e.last_spawn = now;
        e.lib_fd.try_clone().ok()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

use crate::sys::{sendmsg, CmsgHdr, IoVec, MsgHdr};

const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_NOSIGNAL: i32 = 0x4000;

pub(crate) const fn cmsg_align(len: usize) -> usize {
    let a = std::mem::size_of::<usize>();
    (len + a - 1) & !(a - 1)
}

/// Pass `fd_to_send` over the unix socket `sock` (SCM_RIGHTS, one marker byte), non-blocking.
pub fn send_fd(sock: RawFd, fd_to_send: RawFd) -> io::Result<()> {
    send_fd_with_flag(sock, fd_to_send, 0)
}

/// Pass `fd_to_send` with a 1-byte `flag` payload over SCM_RIGHTS, non-blocking.
pub fn send_fd_with_flag(sock: RawFd, fd_to_send: RawFd, flag: u8) -> io::Result<()> {
    const HDR: usize = cmsg_align(std::mem::size_of::<CmsgHdr>());
    const LEN: usize = HDR + std::mem::size_of::<i32>();
    const SPACE: usize = HDR + cmsg_align(std::mem::size_of::<i32>());

    let mut byte = flag;
    let mut iov = IoVec { base: &raw mut byte, len: 1 };
    // usize-aligned buffer of exact CMSG_SPACE(sizeof(int)) bytes (24 on 64-bit, 16 on 32-bit).
    let mut ctrl = [0usize; SPACE / std::mem::size_of::<usize>()];

    // SAFETY: ctrl is SPACE aligned bytes, large enough for CmsgHdr + one i32.
    unsafe {
        let hdr = ctrl.as_mut_ptr().cast::<CmsgHdr>();
        (*hdr).len = LEN;
        (*hdr).level = SOL_SOCKET;
        (*hdr).kind = SCM_RIGHTS;
        std::ptr::write_unaligned(ctrl.as_mut_ptr().cast::<u8>().add(HDR).cast::<i32>(), fd_to_send);

        let msg = MsgHdr {
            name: std::ptr::null_mut(),
            namelen: 0,
            iov: &raw mut iov,
            iovlen: 1,
            control: ctrl.as_mut_ptr().cast::<u8>(),
            controllen: SPACE,
            flags: 0,
        };

        loop {
            let r = sendmsg(sock, &raw const msg, MSG_DONTWAIT | MSG_NOSIGNAL);
            if r > 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;

    fn pair() -> (OwnedFd, OwnedFd) {
        let (a, b) = UnixStream::pair().unwrap();
        (a.into(), b.into())
    }

    #[test]
    fn register_rejects_duplicates_and_overflow() {
        let mut c = Companions::new();
        assert!(c.register("a", pair().0));
        assert!(!c.register("a", pair().0));
        for i in 0..MAX_COMPANIONS - 1 {
            assert!(c.register(&format!("m{i}"), pair().0));
        }
        assert!(!c.register("one-too-many", pair().0));
    }

    #[test]
    fn dead_companion_is_pruned() {
        let mut c = Companions::new();
        c.register("a", pair().0);
        let fail = |_: RawFd, _: RawFd| Err(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(c.send("a", 0, &fail), SendResult::Pruned);
        assert!(!c.contains("a"));
        assert_eq!(c.send("a", 0, &fail), SendResult::NoSuchCompanion);
    }

    #[test]
    fn busy_companion_is_kept() {
        let mut c = Companions::new();
        c.register("a", pair().0);
        let busy = |_: RawFd, _: RawFd| Err(io::Error::from(io::ErrorKind::WouldBlock));
        assert_eq!(c.send("a", 0, &busy), SendResult::Busy);
        assert!(c.contains("a"));
    }

    #[test]
    fn send_fd_delivers_a_working_descriptor() {
        use crate::sys::recvmsg;
        let (tx, rx) = UnixStream::pair().unwrap();
        let (mut keep, give) = UnixStream::pair().unwrap();
        send_fd(tx.as_raw_fd(), give.as_raw_fd()).unwrap();

        const HDR: usize = cmsg_align(std::mem::size_of::<CmsgHdr>());
        const SPACE: usize = HDR + cmsg_align(std::mem::size_of::<i32>());
        let mut byte = 0u8;
        let mut iov = IoVec { base: &raw mut byte, len: 1 };
        let mut ctrl = [0usize; SPACE / std::mem::size_of::<usize>()];
        let mut msg = MsgHdr {
            name: std::ptr::null_mut(), namelen: 0, iov: &raw mut iov, iovlen: 1,
            control: ctrl.as_mut_ptr().cast::<u8>(), controllen: SPACE, flags: 0,
        };
        assert_eq!(unsafe { recvmsg(rx.as_raw_fd(), &raw mut msg, 0) }, 1);
        let got = unsafe { std::ptr::read_unaligned(ctrl.as_ptr().cast::<u8>().add(HDR).cast::<i32>()) };

        // the received fd is the other end of `keep`: write through it, read from `keep`.
        let mut received = unsafe { UnixStream::from_raw_fd(got) };
        use std::io::{Read, Write};
        received.write_all(b"hi").unwrap();
        let mut buf = [0u8; 2];
        keep.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[test]
    fn zn_libs_rate_limits_respawn_preparation() {
        let mut libs = ZnLibs::new();
        let t0 = Instant::now();
        libs.remember("mod_a", pair().0, t0);

        // Within 5s rate limit: no library fd handed out.
        assert!(libs.prepare_respawn("mod_a", t0 + Duration::from_secs(2), RESPAWN_MIN_INTERVAL).is_none());

        // Past 5s: a duplicated library fd is handed out and the timestamp refreshed.
        let t1 = t0 + Duration::from_secs(6);
        assert!(libs.prepare_respawn("mod_a", t1, RESPAWN_MIN_INTERVAL).is_some());

        // Still within 5s of the previous attempt: skipped.
        assert!(libs.prepare_respawn("mod_a", t1 + Duration::from_secs(3), RESPAWN_MIN_INTERVAL).is_none());

        // Past 5s again: allowed.
        let t2 = t1 + Duration::from_secs(5);
        assert!(libs.prepare_respawn("mod_a", t2, RESPAWN_MIN_INTERVAL).is_some());

        // Unknown module: never prepares.
        assert!(libs.prepare_respawn("unknown", t2 + Duration::from_secs(10), RESPAWN_MIN_INTERVAL).is_none());
    }
}
