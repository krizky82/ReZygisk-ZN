//! The daemon's accept loop. Rust owns the connection lifecycle (accept, timeouts, reading the
//! action byte, ALWAYS closing the client fd); request handlers run on worker threads through a
//! callback. A bad or silent client can no longer end the loop or leak a descriptor.

use crate::framing::read_exact;
use crate::sys::{accept4, close, setsockopt, shutdown};
use std::ffi::c_void;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const SOL_SOCKET: i32 = 1;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SOCK_CLOEXEC: i32 = 0o2000000;

#[repr(C)]
struct TimeVal {
    sec: isize,
    usec: isize,
}

pub fn set_snd_timeout(fd: RawFd, secs: i64) {
    let tv = TimeVal { sec: secs as isize, usec: 0 };
    // SAFETY: tv outlives the call; isize matches time_t/suseconds_t on 32- and 64-bit Android.
    unsafe { setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (&raw const tv).cast::<c_void>(), std::mem::size_of::<TimeVal>() as u32) };
}

pub fn set_timeouts(fd: RawFd, secs: i64) {
    let tv = TimeVal { sec: secs as isize, usec: 0 };
    for opt in [SO_RCVTIMEO, SO_SNDTIMEO] {
        // SAFETY: tv outlives the call; isize matches time_t/suseconds_t on 32- and 64-bit Android.
        unsafe { setsockopt(fd, SOL_SOCKET, opt, (&raw const tv).cast::<c_void>(), std::mem::size_of::<TimeVal>() as u32) };
    }
}

/// Upper bound on concurrently running request handlers. Past it the accept thread runs the
/// handler itself, which is the old serial behaviour and gives natural back-pressure.
const MAX_WORKERS: usize = 32;
const WORKER_STACK: usize = 512 * 1024;
const SHUT_RDWR: i32 = 2;

/// Serve until the listener fails fatally (`Err`) or a handler asks to stop (`Ok`).
///
/// The accept thread owns the connection lifecycle: accept, read the action byte, hand the
/// client to a worker thread (so one slow handler never blocks the others), and ensure the
/// fd is always closed. Actions listed in `inline_actions` run on the accept thread itself so
/// they stay ordered with respect to every connection accepted after them.
pub fn serve(
    listener: RawFd,
    client_timeout_secs: i64,
    inline_actions: &[u8],
    dispatch: impl Fn(u8, RawFd) -> bool + Sync,
) -> io::Result<()> {
    let stop = AtomicBool::new(false);
    let active = AtomicUsize::new(0);

    let run = |action: u8, client: RawFd| {
        let wants_stop = dispatch(action, client);
        // SAFETY: we own `client`.
        unsafe { close(client) };
        if wants_stop {
            stop.store(true, Ordering::Release);
            // Wakes a blocked accept4 on the listener (it then fails with EINVAL).
            // SAFETY: shutdown on a listening socket fd is harmless if already closed down.
            unsafe { shutdown(listener, SHUT_RDWR) };
        }
        active.fetch_sub(1, Ordering::AcqRel);
    };
    let run = &run;

    std::thread::scope(|scope| loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }

        // SAFETY: null addr/len is valid for accept4.
        let client = unsafe { accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), SOCK_CLOEXEC) };
        if client < 0 {
            let e = io::Error::last_os_error();
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            match e.kind() {
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => continue,
                _ => match e.raw_os_error() {
                    Some(103 | 104) => continue, // ECONNABORTED, ECONNRESET
                    Some(12 | 23 | 24 | 105) => {
                        // ENOMEM, ENFILE, EMFILE, ENOBUFS: transient resource exhaustion
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        continue;
                    }
                    _ => return Err(e),
                },
            }
        }

        let action_timeout = if client_timeout_secs > 1 { 1 } else { client_timeout_secs };
        set_timeouts(client, action_timeout);

        let mut action = [0u8; 1];
        if read_exact(client, &mut action).is_err() {
            // silent / broken client: just drop it
            // SAFETY: we own `client`.
            unsafe { close(client) };
            continue;
        }
        if client_timeout_secs != action_timeout {
            set_timeouts(client, client_timeout_secs);
        }
        let action = action[0];

        active.fetch_add(1, Ordering::AcqRel);
        if inline_actions.contains(&action) || active.load(Ordering::Acquire) > MAX_WORKERS {
            run(action, client);
            continue;
        }
        let spawned = std::thread::Builder::new()
            .stack_size(WORKER_STACK)
            .spawn_scoped(scope, move || run(action, client));
        if spawned.is_err() {
            run(action, client);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn sock_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("zrs-serve-{}-{tag}.sock", std::process::id()))
    }

    #[test]
    fn dispatches_actions_survives_bad_clients_and_closes_fds() {
        let path = sock_path("a");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let lfd = l.as_raw_fd();

        let p2 = path.clone();
        let clients = std::thread::spawn(move || {
            // a client that connects and disconnects without sending anything
            drop(UnixStream::connect(&p2).unwrap());
            // real requests
            for a in [7u8, 9, 255] {
                let mut s = UnixStream::connect(&p2).unwrap();
                s.write_all(&[a]).unwrap();
            }
        });

        let seen = std::sync::Mutex::new(Vec::new());
        let r = serve(lfd, 5, &[], |a, fd| {
            seen.lock().unwrap().push(a);
            assert!(fd > 2);
            a == 255 // stop on the sentinel
        });
        clients.join().unwrap();
        assert!(r.is_ok());
        let mut seen = seen.into_inner().unwrap();
        seen.sort_unstable();
        assert_eq!(seen, vec![7, 9, 255]); // the silent client did not end the loop
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fatal_listener_error_is_reported() {
        let r = serve(-1, 5, &[], |_, _| false);
        assert!(r.is_err());
    }

    #[test]
    fn silent_client_times_out_instead_of_wedging() {
        let path = sock_path("b");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let lfd = l.as_raw_fd();
        let p2 = path.clone();
        let t = std::thread::spawn(move || {
            let _silent = UnixStream::connect(&p2).unwrap(); // connects, never writes, stays open
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let mut s = UnixStream::connect(&p2).unwrap();
            s.write_all(&[1]).unwrap();
        });
        let start = std::time::Instant::now();
        let hit = AtomicBool::new(false);
        serve(lfd, 1, &[], |_, _| { hit.store(true, Ordering::SeqCst); true }).unwrap();
        t.join().unwrap();
        assert!(hit.load(Ordering::SeqCst));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn slow_handler_does_not_block_other_clients() {
        let path = sock_path("c");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let lfd = l.as_raw_fd();
        let p2 = path.clone();
        let t = std::thread::spawn(move || {
            UnixStream::connect(&p2).unwrap().write_all(&[1]).unwrap(); // slow
            std::thread::sleep(std::time::Duration::from_millis(100));
            UnixStream::connect(&p2).unwrap().write_all(&[2]).unwrap(); // fast
        });
        let order = std::sync::Mutex::new(Vec::new());
        serve(lfd, 5, &[], |a, _| {
            if a == 1 {
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
            order.lock().unwrap().push(a);
            a == 1 // stop once the slow one finishes
        })
        .unwrap();
        t.join().unwrap();
        assert_eq!(order.into_inner().unwrap(), vec![2, 1]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn inline_actions_run_in_accept_order() {
        let path = sock_path("d");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let lfd = l.as_raw_fd();
        let p2 = path.clone();
        let t = std::thread::spawn(move || {
            for a in [6u8, 6, 6, 9] {
                UnixStream::connect(&p2).unwrap().write_all(&[a]).unwrap();
            }
        });
        let order = std::sync::Mutex::new(Vec::new());
        serve(lfd, 5, &[6], |a, _| {
            order.lock().unwrap().push(a);
            a == 9
        })
        .unwrap();
        t.join().unwrap();
        assert_eq!(order.into_inner().unwrap(), vec![6, 6, 6, 9]);
        let _ = std::fs::remove_file(&path);
    }
}
