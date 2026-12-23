//! Bounded, EINTR-safe wire framing for the daemon's client protocol.
//!
//! Wire format is unchanged: integers are native-endian, strings are `size_t` length +
//! bytes (no terminator). What changes is robustness: short reads/writes are completed,
//! EINTR is retried, string buffers are always NUL-terminated and never overrun, and a
//! received SCM_RIGHTS message can never leak descriptors it carried beyond the first.

use crate::companions::cmsg_align;
use crate::sys::{close, read, recvmsg, write, CmsgHdr, IoVec, MsgHdr};
use std::ffi::c_void;
use std::io;
use std::os::fd::RawFd;

const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_CTRUNC: i32 = 0x8;
const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;
/// Descriptors accepted per message; extra ones are closed, never leaked.
const MAX_FDS: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Clean EOF before any byte was read.
    Eof,
    /// Peer closed in the middle of a frame.
    Truncated,
    Io(i32),
    /// Frame larger than the caller's buffer.
    TooLong,
}

fn raw_read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: buf is a valid writable slice.
        let r = unsafe { read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if r >= 0 {
            return Ok(r as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn raw_write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: buf is a valid readable slice.
        let r = unsafe { write(fd, buf.as_ptr().cast::<c_void>(), buf.len()) };
        if r >= 0 {
            return Ok(r as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Fill `buf` completely.
pub fn read_exact(fd: RawFd, buf: &mut [u8]) -> Result<(), ReadError> {
    let mut done = 0;
    while done < buf.len() {
        match raw_read(fd, &mut buf[done..]) {
            Ok(0) => return Err(if done == 0 { ReadError::Eof } else { ReadError::Truncated }),
            Ok(n) => done += n,
            Err(e) => return Err(ReadError::Io(e.raw_os_error().unwrap_or(-1))),
        }
    }
    Ok(())
}

pub fn write_all(fd: RawFd, buf: &[u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        match raw_write(fd, &buf[done..])? {
            0 => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            n => done += n,
        }
    }
    Ok(())
}

/// Read a length-prefixed string into `out`, always NUL-terminating it.
/// `out.len()` is the C buffer size; the string must fit with its terminator.
pub fn read_string(fd: RawFd, out: &mut [u8]) -> Result<usize, ReadError> {
    if out.is_empty() {
        return Err(ReadError::TooLong);
    }
    out[0] = 0;

    let mut len_bytes = [0u8; std::mem::size_of::<usize>()];
    read_exact(fd, &mut len_bytes)?;
    let len = usize::from_ne_bytes(len_bytes);

    if len > out.len() - 1 {
        return Err(ReadError::TooLong);
    }
    if len > 0 {
        read_exact(fd, &mut out[..len]).map_err(|e| if e == ReadError::Eof { ReadError::Truncated } else { e })?;
    }
    out[len] = 0;
    Ok(len)
}

pub fn write_string(fd: RawFd, s: &[u8]) -> io::Result<()> {
    write_all(fd, &s.len().to_ne_bytes())?;
    write_all(fd, s)
}

/// Receive one descriptor sent with SCM_RIGHTS. Any additional descriptors in the same
/// message are closed; a truncated control message yields an error.
pub fn read_fd(fd: RawFd) -> io::Result<RawFd> {
    read_fd_with_flag(fd).map(|(f, _)| f)
}

/// Receive one descriptor and its 1-byte marker flag over SCM_RIGHTS.
pub fn read_fd_with_flag(fd: RawFd) -> io::Result<(RawFd, u8)> {
    // SAFETY: we own every descriptor the kernel installed for us, so closing the surplus is sound.
    read_fd_with(fd, &|f| unsafe {
        close(f);
    })
}

fn read_fd_with(fd: RawFd, closer: &dyn Fn(RawFd)) -> io::Result<(RawFd, u8)> {
    // write_fd sends exactly one marker byte with each descriptor; read exactly that, so no
    // following protocol bytes can be swallowed.
    let mut data = [0u8; 1];
    let mut iov = IoVec { base: data.as_mut_ptr(), len: data.len() };
    const HDR: usize = cmsg_align(std::mem::size_of::<CmsgHdr>());
    const CTRL_SPACE: usize = HDR + cmsg_align(MAX_FDS * std::mem::size_of::<i32>());
    let mut ctrl = [0usize; CTRL_SPACE / std::mem::size_of::<usize>()];
    let mut msg = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: ctrl.as_mut_ptr().cast::<u8>(),
        controllen: std::mem::size_of_val(&ctrl),
        flags: 0,
    };

    let r = loop {
        // SAFETY: msg points at live, correctly sized buffers.
        let r = unsafe { recvmsg(fd, &raw mut msg, MSG_CMSG_CLOEXEC) };
        if r >= 0 {
            break r;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    if r == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }

    let bytes = unsafe { std::slice::from_raw_parts(ctrl.as_ptr().cast::<u8>(), msg.controllen) };
    let fds = parse_rights(bytes);

    let mut first = None;
    for f in fds {
        if first.is_none() {
            first = Some(f);
        } else {
            closer(f);
        }
    }

    if msg.flags & MSG_CTRUNC != 0 {
        // Some descriptors were dropped by the kernel; do not trust a partial message.
        if let Some(f) = first {
            closer(f);
        }
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }

    first
        .map(|f| (f, data[0]))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// Walk the control buffer and collect every SCM_RIGHTS descriptor.
fn parse_rights(ctrl: &[u8]) -> Vec<RawFd> {
    const HDR: usize = cmsg_align(std::mem::size_of::<CmsgHdr>());
    let mut out = Vec::new();
    let mut off = 0;

    while off + HDR <= ctrl.len() {
        // SAFETY: bounds checked above; read_unaligned tolerates any alignment.
        let h: CmsgHdr = unsafe { std::ptr::read_unaligned(ctrl[off..].as_ptr().cast::<CmsgHdr>()) };
        if h.len < HDR || h.len > ctrl.len() - off {
            break;
        }
        if h.level == SOL_SOCKET && h.kind == SCM_RIGHTS {
            let payload = &ctrl[off + HDR..off + h.len];
            for c in payload.chunks_exact(4) {
                out.push(i32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
            }
        }
        let step = cmsg_align(h.len);
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::companions::send_fd;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn string_roundtrip_and_always_terminated() {
        let (a, b) = UnixStream::pair().unwrap();
        write_string(a.as_raw_fd(), b"hello").unwrap();
        let mut buf = [0xffu8; 16];
        assert_eq!(read_string(b.as_raw_fd(), &mut buf), Ok(5));
        assert_eq!(&buf[..6], b"hello\0");

        write_string(a.as_raw_fd(), b"").unwrap();
        let mut buf = [0xffu8; 4];
        assert_eq!(read_string(b.as_raw_fd(), &mut buf), Ok(0));
        assert_eq!(buf[0], 0); // empty string is terminated too (the C version left it unset)
    }

    #[test]
    fn oversized_string_is_rejected_without_overrun() {
        let (a, b) = UnixStream::pair().unwrap();
        write_string(a.as_raw_fd(), b"0123456789").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(read_string(b.as_raw_fd(), &mut buf), Err(ReadError::TooLong));
        assert_eq!(read_string(b.as_raw_fd(), &mut []), Err(ReadError::TooLong));
    }

    #[test]
    fn short_reads_are_completed() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let len = 5usize.to_ne_bytes();
        let t = std::thread::spawn(move || {
            a.write_all(&len[..3]).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(30));
            a.write_all(&len[3..]).unwrap();
            a.write_all(b"ab").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(30));
            a.write_all(b"cde").unwrap();
        });
        let mut buf = [0u8; 16];
        assert_eq!(read_string(b.as_raw_fd(), &mut buf), Ok(5));
        assert_eq!(&buf[..5], b"abcde");
        t.join().unwrap();
    }

    #[test]
    fn eof_and_truncation_are_distinguished() {
        let (a, b) = UnixStream::pair().unwrap();
        drop(a);
        let mut one = [0u8; 1];
        assert_eq!(read_exact(b.as_raw_fd(), &mut one), Err(ReadError::Eof));

        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(&[1, 2]).unwrap();
        drop(a);
        let mut four = [0u8; 4];
        assert_eq!(read_exact(b.as_raw_fd(), &mut four), Err(ReadError::Truncated));
    }

    #[test]
    fn read_fd_returns_first_and_closes_the_rest() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let extras: Vec<_> = (0..3).map(|_| UnixStream::pair().unwrap().0).collect();
        // send three descriptors in one message by hand
        use crate::sys::sendmsg;
        const HDR: usize = cmsg_align(std::mem::size_of::<CmsgHdr>());
        const SPACE: usize = HDR + cmsg_align(3 * std::mem::size_of::<i32>());
        let mut byte = 0u8;
        let mut iov = IoVec { base: &raw mut byte, len: 1 };
        let mut ctrl = [0usize; SPACE / std::mem::size_of::<usize>()];
        unsafe {
            let h = ctrl.as_mut_ptr().cast::<CmsgHdr>();
            (*h).len = HDR + 12;
            (*h).level = SOL_SOCKET;
            (*h).kind = SCM_RIGHTS;
            for (i, e) in extras.iter().enumerate() {
                std::ptr::write_unaligned(ctrl.as_mut_ptr().cast::<u8>().add(HDR + 4 * i).cast::<i32>(), e.as_raw_fd());
            }
            let msg = MsgHdr { name: std::ptr::null_mut(), namelen: 0, iov: &raw mut iov, iovlen: 1,
                               control: ctrl.as_mut_ptr().cast::<u8>(), controllen: SPACE, flags: 0 };
            assert_eq!(sendmsg(tx.as_raw_fd(), &raw const msg, 0), 1);
        }

        let closed = std::cell::RefCell::new(Vec::new());
        let (got, _) = read_fd_with(rx.as_raw_fd(), &|f| closed.borrow_mut().push(f)).unwrap();
        let closed = closed.into_inner();
        // three descriptors arrived: the first is returned, the other two are closed (not leaked).
        assert_eq!(closed.len(), 2);
        assert!(!closed.contains(&got));
        unsafe {
            close(got);
            for f in closed { close(f); }
        }
    }

    #[test]
    fn read_fd_without_a_descriptor_fails() {
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(&[0]).unwrap();
        assert!(read_fd(b.as_raw_fd()).is_err());
        drop(a);
        assert!(read_fd(b.as_raw_fd()).is_err()); // EOF
    }

    #[test]
    fn read_fd_sets_cloexec() {
        use crate::sys::fcntl;
        const F_GETFD: i32 = 1;
        const FD_CLOEXEC: i32 = 1;
        let (tx, rx) = UnixStream::pair().unwrap();
        let (give, _other) = UnixStream::pair().unwrap();
        send_fd(tx.as_raw_fd(), give.as_raw_fd()).unwrap();
        let got = read_fd(rx.as_raw_fd()).unwrap();
        let flags = unsafe { fcntl(got, F_GETFD) };
        unsafe { close(got); }
        assert!(flags >= 0 && (flags & FD_CLOEXEC) != 0);
    }
}
