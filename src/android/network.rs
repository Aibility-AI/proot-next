//! Translate unscoped Unix sockets and enforce the browser's managed IPC allowlist.

use super::config::{broker_pid, socks_path, workbench_mode, x11_path};
use super::credentials::{bind_dbus_client, dbus_destination};
use super::relay::{BridgeKind, bridge};
use super::socket::{domain, duplicate, new_stream, peer, unix_address};
use crate::sys::{self, Result};
use crate::syscall::notify::{Outcome, Req};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

// Keep the actual Unix socket and its flags/options rather than relying on
// /proc/net/unix (restricted for Android app UIDs). Unscoped callers retain
// normal INET and abstract socket behavior; only filesystem paths translate.
/// Translate filesystem Unix socket addresses for unscoped tracees.
///
/// # Arguments
/// * `r` - Bind or connect notification.
/// * `connect` - True for connect; false for bind.
///
/// # Errors
/// Returns the translation, descriptor, or socket-operation errno on failure.
pub(super) fn unscoped_sockaddr(r: &Req, connect: bool) -> Result<Outcome> {
    let n = r.arg(2) as usize;
    if !(3..=110).contains(&n) || r.arg(1) == 0 {
        return Ok(Outcome::Continue);
    }
    let a = r.read(r.arg(1), n)?;
    if a[..2] != (libc::AF_UNIX as u16).to_ne_bytes() || a[2] == 0 {
        return Ok(Outcome::Continue);
    }
    let end = a[2..].iter().position(|x| *x == 0).map(|x| x + 2).unwrap_or(n);
    let guest = &a[2..end];
    let resolved = r.translate(libc::AT_FDCWD, guest, connect)?;
    if !connect {
        r.check_creatable(&resolved)
            .map_err(|e| if e == libc::EEXIST { libc::EADDRINUSE } else { e })?;
    }
    let mut host = resolved.host.clone();
    let mut parent = None;
    if host.len() >= 108 {
        let (dir, short) = resolved.pinned_parent().ok_or(libc::ENAMETOOLONG)?;
        host = short;
        parent = Some(dir);
    }
    let address = unix_address(&host)?;
    let fd = duplicate(r)?;
    if domain(&fd)? != libc::AF_UNIX {
        return Err(libc::EAFNOSUPPORT);
    }
    r.valid()?;
    if !connect {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        sys::check(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } as i64)?;
        let mode = (st.st_mode & 0o777) & !r.ctx.procs.umask(r.pid as i32);
        sys::check(unsafe { libc::fchmod(fd.as_raw_fd(), mode) } as i64)?;
        sys::check(
            unsafe { libc::bind(fd.as_raw_fd(), address.as_ptr().cast(), address.len() as _) } as i64,
        )?;
        if let Some(inode) = crate::syscall::names::unix_socket(std::process::id(), fd.as_raw_fd()) {
            r.ctx.names.bound(inode, guest, &host, parent);
        }
    } else {
        if workbench_mode() && dbus_destination(guest) {
            bind_dbus_client(r, &fd)?;
        }
        r.taken();
        sys::check(
            unsafe { libc::connect(fd.as_raw_fd(), address.as_ptr().cast(), address.len() as _) } as i64,
        )?;
    }
    Ok(Outcome::Value(Ok(0)))
}

/// Connect a restricted browser through a managed byte-only relay.
///
/// # Arguments
/// * `r` - Connect notification.
/// * `private_path` - Private BiDi listener path whose parent holds relay sockets.
///
/// # Errors
/// Rejects unmanaged destinations and failed peer, descriptor, or filesystem checks.
pub(super) fn broker_connect(r: &Req, private_path: &[u8]) -> Result<Outcome> {
    let n = r.arg(2) as usize;
    if !(3..=110).contains(&n) {
        return Err(libc::EACCES);
    }
    let a = r.read(r.arg(1), n)?;
    if a[..2] != (libc::AF_UNIX as u16).to_ne_bytes() {
        return Err(libc::EACCES);
    }
    let private_parent = std::path::Path::new(std::ffi::OsStr::from_bytes(private_path))
        .parent()
        .ok_or(libc::EINVAL)?;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let pm = std::fs::symlink_metadata(private_parent).map_err(|_| libc::EACCES)?;
    if !pm.is_dir()
        || pm.uid() != unsafe { libc::geteuid() }
        || pm.mode() & 0o777 != 0o700
        || std::fs::canonicalize(private_parent).map_err(|_| libc::EACCES)? != private_parent
    {
        return Err(libc::EACCES);
    }
    let abstract_addr = a[2] == 0;
    let name = if abstract_addr {
        &a[3..]
    } else {
        let end = a[2..].iter().position(|x| *x == 0).map(|x| x + 2).unwrap_or(n);
        &a[2..end]
    };
    // A translated Debian pathname may exceed sockaddr_un even though the
    // guest path fits. Pin its parent for the actual connection as in the
    // ordinary Unix translation path. Keep it alive through peer verification.
    let mut desktop_parent = None;
    let (external_address, kind, peer_path) = if !abstract_addr && name == b"/run/workbench/bidi/socks.sock" {
        let host = socks_path().ok_or(libc::EACCES)?;
        let host_obj = std::path::Path::new(&host);
        if host_obj.parent() != Some(private_parent) {
            return Err(libc::EACCES);
        }
        let sm = std::fs::symlink_metadata(host_obj).map_err(|e| e.raw_os_error().unwrap_or(libc::EACCES))?;
        if !sm.file_type().is_socket() || sm.uid() != unsafe { libc::geteuid() } || sm.mode() & 0o777 != 0o600
        {
            return Err(libc::EACCES);
        }
        (unix_address(host.as_bytes())?, BridgeKind::Socks, None)
    } else if workbench_mode() && name == b"/tmp/.X11-unix/X98" {
        let host = x11_path().ok_or(libc::EACCES)?;
        (
            unix_address(host.as_bytes())?,
            BridgeKind::Desktop,
            Some(b"/usr/bin/Xtigervnc".as_slice()),
        )
    } else if workbench_mode() && dbus_destination(name) {
        let external = if abstract_addr {
            a.clone()
        } else {
            let resolved = r.translate(libc::AT_FDCWD, name, true)?;
            if resolved.host.len() >= 108 {
                let (dir, short) = resolved.pinned_parent().ok_or(libc::ENAMETOOLONG)?;
                desktop_parent = Some(dir);
                unix_address(&short)?
            } else {
                unix_address(&resolved.host)?
            }
        };
        (
            external,
            BridgeKind::Desktop,
            Some(b"/usr/bin/dbus-daemon".as_slice()),
        )
    } else {
        if workbench_mode() {
            eprintln!("WB_NEXT_EGRESS rejected unmanaged Unix peer");
        }
        return Err(libc::EACCES);
    };
    let guest = duplicate(r)?;
    if domain(&guest)? != libc::AF_UNIX {
        return Err(libc::EACCES);
    }
    let external = new_stream()?;
    if kind == BridgeKind::Desktop && dbus_destination(name) {
        bind_dbus_client(r, &external)?;
    }
    r.valid()?;
    sys::check(unsafe {
        libc::connect(
            external.as_raw_fd(),
            external_address.as_ptr().cast(),
            external_address.len() as _,
        )
    } as i64)?;
    let credentials = peer(&external)?;
    drop(desktop_parent);
    if kind == BridgeKind::Socks {
        if let Some(raw) = broker_pid()
            && raw.to_str().and_then(|s| s.parse::<i32>().ok()) != Some(credentials.pid)
        {
            return Err(libc::EACCES);
        }
    } else {
        let info = r.ctx.procs.named(credentials.pid).ok_or(libc::EACCES)?;
        if info.browser_scoped || info.exe_guest.as_deref() != peer_path {
            eprintln!("WB_NEXT_EGRESS rejected desktop peer identity");
            return Err(libc::EACCES);
        }
    }
    static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let relay_path = private_parent.join(format!(
        "r{}",
        ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let path = relay_path.as_os_str().as_bytes();
    let relay_address = unix_address(path)?;
    let local = new_stream()?;
    let cpath = std::ffi::CString::new(path).map_err(|_| libc::EINVAL)?;
    sys::check(unsafe {
        libc::bind(
            local.as_raw_fd(),
            relay_address.as_ptr().cast(),
            relay_address.len() as _,
        )
    } as i64)?;
    struct Cleanup(std::ffi::CString);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            unsafe {
                libc::unlink(self.0.as_ptr());
            }
        }
    }
    let _cleanup = Cleanup(cpath);
    sys::check(unsafe { libc::chmod(_cleanup.0.as_ptr(), 0o600) } as i64)?;
    sys::check(unsafe { libc::listen(local.as_raw_fd(), 1) } as i64)?;
    r.valid()?;
    sys::check(unsafe {
        libc::connect(
            guest.as_raw_fd(),
            relay_address.as_ptr().cast(),
            relay_address.len() as _,
        )
    } as i64)?;
    let accepted = sys::check(unsafe {
        libc::accept4(
            local.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    } as i64)?;
    let accepted = unsafe { OwnedFd::from_raw_fd(accepted as i32) };
    bridge(accepted, external, kind)?;
    Ok(Outcome::Value(Ok(0)))
}
