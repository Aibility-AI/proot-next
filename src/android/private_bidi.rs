//! Virtualize the managed browser's private BiDi listener and dispatch socket policy.

use super::config::socket_path;
pub(crate) use super::config::{check_configuration, enabled, scoped_mode, strict, workbench_mode};
use super::credentials::{SO_PEERPIDFD_LINUX, virtual_dbus_peerpidfd, virtual_peer_credentials};
use super::network::{broker_connect, unscoped_sockaddr};
use super::relay::{BridgeKind, bridge};
pub(crate) use super::scope::exec_scope;
use super::scope::scoped;
use super::socket::{domain, duplicate, is_private, local_name, nonblock, peer, valid_kind};
use crate::sys::{self, Result};
use crate::syscall::{
    notify::{Outcome, Req},
    nr::*,
};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

fn make_socket(r: &Req) -> Result<Outcome> {
    let family = r.arg(0) as i32;
    let kind = r.arg(1) as i32;
    let protocol = r.arg(2) as i32;
    if family == libc::AF_UNIX {
        if strict() && (!valid_kind(kind) || protocol != 0) {
            return Err(libc::EAFNOSUPPORT);
        }
        return Ok(Outcome::Continue);
    }
    if !matches!(family, libc::AF_INET | libc::AF_INET6)
        || kind & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) != libc::SOCK_STREAM
        || !matches!(protocol, 0 | libc::IPPROTO_TCP)
    {
        return Err(libc::EAFNOSUPPORT);
    }
    r.valid()?;
    let fd = sys::check(unsafe { libc::socket(libc::AF_UNIX, kind | libc::SOCK_CLOEXEC, 0) } as i64)?;
    Ok(Outcome::Fd {
        fd: fd as i32,
        cloexec: kind & libc::SOCK_CLOEXEC != 0,
    })
}
fn bind(r: &Req, path: &[u8]) -> Result<Outcome> {
    let n = r.arg(2) as usize;
    if !(2..=110).contains(&n) {
        return Err(libc::EINVAL);
    }
    let a = r.read(r.arg(1), n)?;
    let family = u16::from_ne_bytes([a[0], a[1]]) as i32;
    if family == libc::AF_UNIX {
        if strict() {
            return Err(libc::EACCES);
        }
        // Use ordinary Unix path translation when strict enforcement is disabled.
        return crate::syscall::direct::dispatch(r, BIND).unwrap_or(Err(libc::EOPNOTSUPP));
    }
    if family != libc::AF_INET || n != 16 || a[2..4] != 9229u16.to_be_bytes() || a[4..8] != [127, 0, 0, 1] {
        return Err(libc::EACCES);
    }
    if path.is_empty() || path.len() >= 108 || path[0] != b'/' || path.contains(&0) {
        return Err(libc::EINVAL);
    }
    let path_obj = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    let parent = path_obj.parent().ok_or(libc::EINVAL)?;
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| libc::EACCES)?;
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o700
    {
        return Err(libc::EACCES);
    }
    if std::fs::canonicalize(parent).map_err(|_| libc::EACCES)? != parent {
        return Err(libc::EACCES);
    }
    let fd = duplicate(r)?;
    if domain(&fd)? != libc::AF_UNIX {
        return Err(libc::EACCES);
    }
    let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
    address.extend_from_slice(path);
    address.push(0);
    r.valid()?;
    sys::check(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            address.as_ptr().cast(),
            address.len() as libc::socklen_t,
        )
    } as i64)?;
    let cpath = std::ffi::CString::new(path).map_err(|_| libc::EINVAL)?;
    if unsafe { libc::chmod(cpath.as_ptr(), 0o600) } != 0 {
        unsafe {
            libc::unlink(cpath.as_ptr());
        }
        return Err(libc::EACCES);
    }
    Ok(Outcome::Value(Ok(0)))
}

fn listen(r: &Req, path: &[u8]) -> Result<Outcome> {
    let fd = duplicate(r)?;
    if domain(&fd)? != libc::AF_UNIX {
        return Err(libc::EACCES);
    }
    r.valid()?;
    if strict() && !is_private(&local_name(&fd)?, path) {
        return Err(libc::EACCES);
    }
    sys::check(unsafe { libc::listen(fd.as_raw_fd(), r.arg(1) as i32) } as i64)?;
    if workbench_mode() {
        eprintln!("WORKBENCH_PROOT_BIDI_BIND_OK 4");
    }
    Ok(Outcome::Value(Ok(0)))
}

fn name(r: &Req, path: &[u8], peer: bool) -> Result<Outcome> {
    let fd = duplicate(r)?;
    let actual = local_name(&fd)?;
    if !is_private(&actual, path) {
        return Ok(Outcome::Continue);
    }
    if peer {
        let mut a = [0u8; 110];
        let mut n = a.len() as libc::socklen_t;
        sys::check(unsafe { libc::getpeername(fd.as_raw_fd(), a.as_mut_ptr().cast(), &mut n) } as i64)?;
    }
    let room = u32::from_ne_bytes(r.read(r.arg(2), 4)?.try_into().map_err(|_| libc::EFAULT)?) as usize;
    let mut a = [0u8; 16];
    a[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    a[2..4].copy_from_slice(&(if peer { 1024u16 } else { 9229u16 }).to_be_bytes());
    a[4..8].copy_from_slice(&[127, 0, 0, 1]);
    r.valid()?;
    r.write(r.arg(1), &a[..room.min(a.len())])?;
    r.write(r.arg(2), &(a.len() as u32).to_ne_bytes())?;
    Ok(Outcome::Value(Ok(0)))
}

/// Route private transport and scoped socket notifications.
///
/// # Arguments
/// * `r` - Tracee notification.
/// * `nr` - Canonical syscall number.
///
/// # Returns
/// None for a syscall outside this module's policy; otherwise the result of handling it.
pub(crate) fn dispatch(r: &Req, nr: i64) -> Option<Result<Outcome>> {
    let path = socket_path()?;
    if super::transparent_tcp::enabled()
        && matches!(
            nr,
            SOCKET
                | CONNECT
                | GETSOCKOPT
                | SETSOCKOPT
                | BIND
                | LISTEN
                | GETSOCKNAME
                | GETPEERNAME
                | ACCEPT
                | ACCEPT4
        )
    {
        match scoped(r) {
            Err(e) => return Some(Err(e)),
            Ok(false) => {
                if let Some(answer) = super::transparent_tcp::dispatch(r, nr) {
                    return Some(answer);
                }
            }
            Ok(true) => {}
        }
    }
    if nr == SETSOCKOPT {
        return Some(Ok(Outcome::Continue));
    }
    if nr == GETSOCKOPT {
        return Some(
            if workbench_mode() && r.view().fake_root && r.arg(1) as i32 == libc::SOL_SOCKET {
                match r.arg(2) as i32 {
                    libc::SO_PEERCRED => virtual_peer_credentials(r),
                    SO_PEERPIDFD_LINUX => virtual_dbus_peerpidfd(r),
                    _ => Ok(Outcome::Continue),
                }
            } else {
                Ok(Outcome::Continue)
            },
        );
    }
    if !matches!(
        nr,
        SOCKET
            | SOCKETPAIR
            | BIND
            | LISTEN
            | CONNECT
            | GETSOCKNAME
            | GETPEERNAME
            | ACCEPT
            | ACCEPT4
            | PIDFD_GETFD
    ) {
        return None;
    }
    if strict() && scoped_mode() {
        match scoped(r) {
            Err(e) => return Some(Err(e)),
            Ok(false) => {
                return match nr {
                    SOCKET | SOCKETPAIR | LISTEN | GETPEERNAME | ACCEPT | ACCEPT4 | PIDFD_GETFD => {
                        Some(Ok(Outcome::Continue))
                    }
                    BIND | CONNECT => Some(unscoped_sockaddr(r, nr == CONNECT)),
                    _ => None,
                };
            }
            Ok(true) => {}
        }
    }
    Some(match nr {
        SOCKET => make_socket(r),
        SOCKETPAIR
            if r.arg(0) as i32 == libc::AF_UNIX
                && (!strict()
                    || (matches!(
                        (r.arg(1) as i32) & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC),
                        libc::SOCK_STREAM | libc::SOCK_SEQPACKET
                    ) && r.arg(2) == 0)) =>
        {
            Ok(Outcome::Continue)
        }
        SOCKETPAIR => Err(libc::EAFNOSUPPORT),
        BIND => bind(r, path),
        LISTEN => listen(r, path),
        CONNECT if strict() => broker_connect(r, path),
        ACCEPT | ACCEPT4 if strict() => private_accept(r, path, nr == ACCEPT4),
        PIDFD_GETFD if strict() => Err(libc::EPERM),
        GETSOCKNAME => name(r, path, false),
        GETPEERNAME => name(r, path, true),
        _ => return None,
    })
}
fn private_accept(r: &Req, path: &[u8], has_flags: bool) -> Result<Outcome> {
    let listener = duplicate(r)?;
    if !is_private(&local_name(&listener)?, path) {
        return Err(libc::EACCES);
    }
    let flags = if has_flags { r.arg(3) as i32 } else { 0 };
    if flags & !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) != 0 {
        return Err(libc::EINVAL);
    }
    if unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK == 0 {
        return Err(libc::EOPNOTSUPP);
    }
    let room = if r.arg(1) != 0 {
        u32::from_ne_bytes(r.read(r.arg(2), 4)?.try_into().map_err(|_| libc::EFAULT)?) as usize
    } else {
        0
    };
    r.valid()?;
    let accepted = sys::check(unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    } as i64)?;
    let external = unsafe { OwnedFd::from_raw_fd(accepted as i32) };
    peer(&external)?;
    let mut pair = [0i32; 2];
    sys::check(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } as i64)?;
    let guest = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let internal = unsafe { OwnedFd::from_raw_fd(pair[1]) };
    if flags & libc::SOCK_NONBLOCK != 0 {
        nonblock(&guest)?;
    }
    if r.arg(1) != 0 {
        let mut a = [0u8; 16];
        a[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        a[2..4].copy_from_slice(&1024u16.to_be_bytes());
        a[4..8].copy_from_slice(&[127, 0, 0, 1]);
        r.valid()?;
        r.write(r.arg(1), &a[..room.min(a.len())])?;
        r.write(r.arg(2), &(a.len() as u32).to_ne_bytes())?;
    }
    bridge(internal, external, BridgeKind::Bidi)?;
    Ok(Outcome::Fd {
        fd: guest.into_raw_fd(),
        cloexec: flags & libc::SOCK_CLOEXEC != 0,
    })
}
