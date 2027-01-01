//! Kernel socketpair identity, pre-connect writability gate and peer liveness.

use crate::android::socket::nonblock;
use crate::sys::{self, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const SO_COOKIE_LINUX: i32 = 57;

pub(super) fn cookie(fd: &OwnedFd) -> Result<u64> {
    let mut value = 0u64;
    let mut size = 8u32;
    sys::check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_COOKIE_LINUX,
            (&mut value as *mut u64).cast(),
            &mut size,
        )
    } as i64)?;
    if size != 8 || value == 0 {
        return Err(libc::EIO);
    }
    Ok(value)
}

pub(super) fn pair_gate(kind: i32) -> Result<(OwnedFd, OwnedFd, usize)> {
    let mut raw = [0; 2];
    sys::check(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            raw.as_mut_ptr(),
        )
    } as i64)?;
    let guest = unsafe { OwnedFd::from_raw_fd(raw[0]) };
    let held = unsafe { OwnedFd::from_raw_fd(raw[1]) };
    let buffer = 32768i32;
    sys::check(unsafe {
        libc::setsockopt(
            guest.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&buffer as *const i32).cast(),
            4,
        )
    } as i64)?;
    let filler = [0xa5u8; 4096];
    let mut total = 0usize;
    for chunk in [filler.len(), 1] {
        loop {
            let n = unsafe {
                libc::send(
                    guest.as_raw_fd(),
                    filler.as_ptr().cast(),
                    chunk,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if n > 0 {
                total += n as usize;
                if total > 262144 {
                    return Err(libc::ENOBUFS);
                }
            } else if n < 0 && sys::errno() == libc::EAGAIN {
                break;
            } else if n < 0 && sys::errno() == libc::EINTR {
                continue;
            } else {
                return Err(libc::EIO);
            }
        }
    }
    let mut probe = libc::pollfd {
        fd: guest.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    if total == 0 || unsafe { libc::poll(&mut probe, 1, 0) } != 0 {
        return Err(libc::EIO);
    }
    nonblock(&held)?;
    if kind & libc::SOCK_NONBLOCK != 0 {
        nonblock(&guest)?;
    }
    Ok((guest, held, total))
}

pub(super) fn drain_gate(fd: &OwnedFd, mut remaining: usize) -> Result<()> {
    let mut bytes = [0u8; 8192];
    while remaining != 0 {
        let n = unsafe {
            libc::read(
                fd.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                remaining.min(bytes.len()),
            )
        };
        if n <= 0 {
            return Err(libc::EIO);
        }
        if bytes[..n as usize].iter().any(|v| *v != 0xa5) {
            return Err(libc::EIO);
        }
        remaining -= n as usize;
    }
    Ok(())
}

pub(super) fn dead_peer(peer: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: peer.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    (unsafe { libc::poll(&mut p, 1, 0) }) > 0
        && p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

pub(super) fn clear_native_error(fd: &OwnedFd) -> Result<()> {
    let mut error = 0i32;
    let mut size = 4u32;
    sys::check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut error as *mut i32).cast(),
            &mut size,
        )
    } as i64)?;
    Ok(())
}
