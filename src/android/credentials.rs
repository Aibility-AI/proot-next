//! Preserve the virtual guest identity for verified private desktop D-Bus peers.

use super::config::workbench_mode;
use super::socket::{duplicate, local_name};
use crate::sys::{self, Result};
use crate::syscall::notify::{Outcome, Req};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::OnceLock;

// The notification worker performs connect on a pinned copy of the
// tracee's socket. The kernel therefore records the worker's PID, not the
// connecting task's PID. For private desktop D-Bus only, identify the
// original task using a never-reused abstract client address bound before
// connect. The address is not a listener and carries no authority by itself:
// the receiver must be a tracked dbus-daemon and SO_PEERCRED must identify
// this supervisor's actual Android UID and PID.
type DbusPeers = std::collections::HashMap<Vec<u8>, (i32, u64)>;
static DBUS_PEERS: OnceLock<std::sync::Mutex<DbusPeers>> = OnceLock::new();
fn dbus_peers() -> &'static std::sync::Mutex<DbusPeers> {
    DBUS_PEERS.get_or_init(|| std::sync::Mutex::new(DbusPeers::new()))
}
/// Check whether the name identifies a managed desktop D-Bus endpoint.
///
/// # Arguments
/// * `name` - Unix socket name from the guest.
pub(super) fn dbus_destination(name: &[u8]) -> bool {
    (name.starts_with(b"/tmp/dbus-") && !name[5..].contains(&b'/'))
        || (name.starts_with(b"/tmp/workbench-atspi-")
            && name.ends_with(b"/at-spi/bus")
            && !name[5..name.len() - 11].contains(&b'/'))
        || name == b"/run/workbench/desktop/session-bus.sock"
}
fn proc_start(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}
/// Bind a unique client address associated with the tracee's verified identity.
///
/// # Arguments
/// * `r` - Connecting tracee notification.
/// * `fd` - Client socket.
///
/// # Errors
/// Refuses stale or unknown identities, ambiguous reused addresses, or exhausted capacity.
pub(super) fn bind_dbus_client(r: &Req, fd: &OwnedFd) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = r.ctx.tgid(r.pid as i32);
    let start = proc_start(pid).ok_or(libc::ESRCH)?;
    if r.ctx.procs.named(pid).is_none() {
        return Err(libc::EACCES);
    }
    let mut peers = dbus_peers().lock().map_err(|_| libc::EIO)?;
    let current = local_name(fd)?;
    if current.len() > 2 {
        // A retry is valid only for the exact already-bound client socket.
        return if peers.get(&current) == Some(&(pid, start)) {
            Ok(())
        } else {
            Err(libc::EACCES)
        };
    }
    if peers.len() >= 4096 {
        peers.retain(|_, (p, t)| proc_start(*p) == Some(*t));
        if peers.len() >= 4096 {
            return Err(libc::ENOSPC);
        }
    }
    let serial = SEQ
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
        .map_err(|_| libc::EOVERFLOW)?;
    let mut addr = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
    addr.push(0);
    addr.extend_from_slice(format!("wb-next-dbus-{}-{serial}", std::process::id()).as_bytes());
    r.valid()?;
    sys::check(unsafe { libc::bind(fd.as_raw_fd(), addr.as_ptr().cast(), addr.len() as _) } as i64)?;
    peers.insert(addr, (pid, start));
    Ok(())
}
fn dbus_peer_pid(r: &Req, fd: &OwnedFd, c: &libc::ucred) -> Result<Option<(i32, u64)>> {
    if c.uid != unsafe { libc::geteuid() } || c.pid != std::process::id() as i32 {
        return Ok(None);
    }
    let caller = r.ctx.procs.named(r.ctx.tgid(r.pid as i32));
    let exe = caller.as_ref().and_then(|i| i.exe_guest.as_deref());
    if exe != Some(b"/usr/bin/dbus-daemon") {
        return Ok(None);
    }
    let mut a = [0u8; 110];
    let mut n = a.len() as libc::socklen_t;
    sys::check(unsafe { libc::getpeername(fd.as_raw_fd(), a.as_mut_ptr().cast(), &mut n) } as i64)?;
    if n as usize > a.len() {
        return Err(libc::EINVAL);
    }
    let peers = dbus_peers().lock().map_err(|_| libc::EIO)?;
    let found = peers.get(&a[..n as usize]);
    let Some(&(pid, start)) = found else {
        return Ok(None);
    };
    if proc_start(pid) != Some(start) || r.ctx.procs.named(pid).is_none() {
        return Err(libc::ESRCH);
    }
    Ok(Some((pid, start)))
}
// Workbench uses a nominal guest UID. AF_UNIX credentials from the same
// Android app need the same identity as getuid/stat for D-Bus EXTERNAL auth.
// Credentials of any other Android UID remain untouched.
/// Return peer credentials consistent with the virtual guest UID.
///
/// # Arguments
/// * `r` - Peer credentials socket-option notification.
///
/// # Errors
/// Returns the descriptor, peer verification, or notification errno.
pub(super) fn virtual_peer_credentials(r: &Req) -> Result<Outcome> {
    let room = u32::from_ne_bytes(r.read(r.arg(4), 4)?.try_into().map_err(|_| libc::EFAULT)?) as usize;
    let fd = duplicate(r)?;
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
    if workbench_mode()
        && let Some((pid, _)) = dbus_peer_pid(r, &fd, &c)?
    {
        c.pid = pid;
    }
    if c.uid == unsafe { libc::geteuid() } {
        let ids = r.ctx.procs.named(c.pid).map(|i| r.ctx.ids_in(&i));
        c.uid = ids.map(|i| i.euid).unwrap_or(r.view().fake_ids.0);
        if c.gid == unsafe { libc::getegid() } {
            c.gid = ids.map(|i| i.egid).unwrap_or(r.view().fake_ids.1);
        }
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&c as *const libc::ucred).cast::<u8>(),
            std::mem::size_of::<libc::ucred>(),
        )
    };
    r.valid()?;
    r.write(r.arg(3), &bytes[..room.min(bytes.len())])?;
    r.write(r.arg(4), &((room.min(bytes.len())) as u32).to_ne_bytes())?;
    Ok(Outcome::Value(Ok(0)))
}
// D-Bus 1.16 prefers an actual SO_PEERPIDFD over numeric SO_PEERCRED.
// Return a kernel pidfd for the same verified identity; never substitute
// an unverified PID or expose a pidfd for an unrelated peer.
/// Linux socket option number for querying the peer process descriptor.
pub(super) const SO_PEERPIDFD_LINUX: i32 = 77;
/// Supply the verified original D-Bus client's pidfd.
///
/// # Arguments
/// * `r` - Peer pidfd socket-option notification.
///
/// # Errors
/// Returns an errno for an invalid descriptor, PID identity, or output buffer.
pub(super) fn virtual_dbus_peerpidfd(r: &Req) -> Result<Outcome> {
    let fd = duplicate(r)?;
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
    let Some((pid, start)) = dbus_peer_pid(r, &fd, &c)? else {
        return Ok(Outcome::Continue);
    };
    let room = u32::from_ne_bytes(r.read(r.arg(4), 4)?.try_into().map_err(|_| libc::EFAULT)?);
    if room < 4 {
        return Err(libc::EINVAL);
    }
    r.read(r.arg(3), 4)?;
    let real = sys::check(unsafe { libc::syscall(434, pid, 0) } as i64)?;
    let real = unsafe { OwnedFd::from_raw_fd(real as i32) };
    if proc_start(pid) != Some(start) || r.ctx.procs.named(pid).is_none() {
        return Err(libc::ESRCH);
    }
    r.valid()?;
    let installed = crate::seccomp::notify::addfd(r.listener, r.id, real.as_raw_fd(), true)?;
    r.write(r.arg(3), &installed.to_ne_bytes())?;
    r.write(r.arg(4), &4u32.to_ne_bytes())?;
    Ok(Outcome::Value(Ok(0)))
}

#[cfg(test)]
mod tests {
    use super::dbus_destination;

    #[test]
    fn managed_dbus_name_patterns() {
        assert!(dbus_destination(b"/tmp/dbus-example"));
        assert!(dbus_destination(b"/tmp/workbench-atspi-example/at-spi/bus"));
        assert!(dbus_destination(b"/run/workbench/desktop/session-bus.sock"));
        assert!(!dbus_destination(b"/tmp/dbus-example/other"));
        assert!(!dbus_destination(
            b"/tmp/workbench-atspi-example/nested/at-spi/bus"
        ));
        assert!(!dbus_destination(
            b"/run/workbench/desktop/session-bus.sock.other"
        ));
    }
}
