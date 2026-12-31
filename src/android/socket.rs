//! Descriptor pinning and Unix stream/address helpers for Android IPC.

use crate::sys::{self, Result};
use crate::syscall::notify::Req;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Check for a stream socket type, allowing only creation flags.
///
/// # Arguments
/// * `kind` - Requested socket type and flags.
pub(super) fn valid_kind(kind: i32) -> bool {
    kind & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) == libc::SOCK_STREAM
}

/// Pin a copy of the tracee's first descriptor argument.
///
/// # Arguments
/// * `r` - Notification whose first argument is the descriptor.
///
/// # Errors
/// Returns an errno when the notification is invalid or the descriptor cannot be duplicated.
pub(super) fn duplicate(r: &Req) -> Result<OwnedFd> {
    r.valid()?;
    let pidfd = sys::check(unsafe { libc::syscall(434, r.ctx.tgid(r.pid as i32), 0) } as i64)?;
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
    let fd = sys::check(unsafe { libc::syscall(438, pidfd.as_raw_fd(), r.arg(0) as i32, 0) } as i64)?;
    r.valid().inspect_err(|_| {
        unsafe { libc::close(fd as i32) };
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Read credentials of a same-UID Unix socket peer.
///
/// # Arguments
/// * `fd` - Connected socket.
///
/// # Errors
/// Returns the credential query errno, or `EACCES` for another UID.
pub(super) fn peer(fd: &OwnedFd) -> Result<libc::ucred> {
    let mut c: libc::ucred = unsafe { std::mem::zeroed() };
    let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    sys::check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut c as *mut libc::ucred).cast(),
            &mut n,
        )
    } as i64)?;
    if c.uid != unsafe { libc::geteuid() } {
        return Err(libc::EACCES);
    }
    Ok(c)
}
/// Query a socket's address family.
///
/// # Arguments
/// * `fd` - Socket descriptor.
///
/// # Errors
/// Returns the socket-option query errno.
pub(super) fn domain(fd: &OwnedFd) -> Result<i32> {
    let mut value = 0i32;
    let mut n = 4;
    sys::check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut value as *mut i32).cast(),
            &mut n,
        )
    } as i64)?;
    Ok(value)
}

/// Read the current local socket address.
///
/// # Arguments
/// * `fd` - Socket descriptor.
///
/// # Errors
/// Returns the address query errno.
pub(super) fn local_name(fd: &OwnedFd) -> Result<Vec<u8>> {
    let mut a = [0u8; 110];
    let mut n = a.len() as libc::socklen_t;
    sys::check(unsafe { libc::getsockname(fd.as_raw_fd(), a.as_mut_ptr().cast(), &mut n) } as i64)?;
    Ok(a[..(n as usize).min(a.len())].to_vec())
}

/// Check whether the address is exactly the private listener pathname.
///
/// # Arguments
/// * `a` - Raw socket address.
/// * `path` - Expected absolute Unix pathname.
pub(super) fn is_private(a: &[u8], path: &[u8]) -> bool {
    a.len() == path.len() + 3
        && a[0..2] == (libc::AF_UNIX as u16).to_ne_bytes()
        && a[2..a.len() - 1] == *path
        && a[a.len() - 1] == 0
}

/// Construct a filesystem Unix socket address.
///
/// # Arguments
/// * `path` - Absolute pathname bytes without the NUL terminator.
///
/// # Errors
/// Returns `EINVAL` if the pathname is invalid or too long.
pub(super) fn unix_address(path: &[u8]) -> Result<Vec<u8>> {
    if path.is_empty() || path.len() >= 108 || path[0] != b'/' || path.contains(&0) {
        return Err(libc::EINVAL);
    }
    let mut a = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
    a.extend_from_slice(path);
    a.push(0);
    Ok(a)
}
/// Create a nonblocking close-on-exec Unix stream.
///
/// # Errors
/// Returns the socket creation errno.
pub(super) fn new_stream() -> Result<OwnedFd> {
    let fd = sys::check(unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    } as i64)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}
/// Enable nonblocking mode while preserving other status flags.
///
/// # Arguments
/// * `fd` - Descriptor to update.
///
/// # Errors
/// Returns the descriptor flag query or update errno.
pub(super) fn nonblock(fd: &OwnedFd) -> Result<()> {
    let f = sys::check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) } as i64)?;
    sys::check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, f as i32 | libc::O_NONBLOCK) } as i64)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_address_matches_only_the_exact_path() {
        let path = b"/private/bidi4.sock";
        let address = unix_address(path).unwrap();
        assert!(is_private(&address, path));
        assert!(!is_private(&address, b"/private/bidi6.sock"));
        assert!(!is_private(&address[..address.len() - 1], path));
        let mut extra = address;
        extra.push(0);
        assert!(!is_private(&extra, path));
    }

    #[test]
    fn unix_address_rejects_invalid_names() {
        for invalid in [b"".as_slice(), b"relative".as_slice(), b"/nul\0name".as_slice()] {
            assert_eq!(unix_address(invalid), Err(libc::EINVAL));
        }
        let mut too_long = vec![b'x'; 108];
        too_long[0] = b'/';
        assert_eq!(unix_address(&too_long), Err(libc::EINVAL));
    }

    #[test]
    fn private_socket_stream_kind_is_narrow() {
        assert!(valid_kind(libc::SOCK_STREAM));
        assert!(valid_kind(
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC
        ));
        assert!(!valid_kind(libc::SOCK_DGRAM));
        assert!(!valid_kind(libc::SOCK_SEQPACKET));
    }
}
