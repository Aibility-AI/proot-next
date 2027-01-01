//! Experimental bounded IPv4 TCP over the private SOCKS broker, with
//! a separate guest-local loopback IPv4/IPv6 listener namespace.
//!
//! The tracee receives one Unix socketpair endpoint at socket creation. Its
//! send queue is filled before ADDFD, and the peer is drained only after the
//! appropriate CONNECT succeeds. The kernel therefore supplies normal
//! readiness transitions to poll/epoll without replacing the descriptor or
//! mediating ordinary stream I/O. Pre-connect I/O and general socket options
//! are outside this experiment.

mod address;
mod broker;
mod local;
mod registry;
mod stream;
#[cfg(test)]
mod tests;

use self::address::{Address, read_address, write_address};
use self::broker::Handshake;
pub(in crate::android) use self::local::{BrowserLocalLease, open_browser_local};
use self::local::{accept_local, bind_local, connect_local, listen_local};
use self::registry::{MAX_SOCKETS, REGISTRY, Record, State, registry};
use self::stream::{clear_native_error, cookie, pair_gate};
use super::config::{strict, workbench_mode};
use super::socket::{duplicate, valid_kind};
use crate::sys::{self, Result};
use crate::syscall::notify::{Outcome, Req};
use crate::syscall::nr::*;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        workbench_mode()
            && strict()
            && std::env::var_os("WB_NEXT_TRANSPARENT_TCP").as_deref() == Some(std::ffi::OsStr::new("1"))
    })
}

fn dns_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        enabled() && std::env::var_os("WB_NEXT_TRANSPARENT_DNS").as_deref() == Some(std::ffi::OsStr::new("1"))
    })
}

pub(crate) fn local_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        dns_enabled() && std::env::var_os("WB_NEXT_LOCAL_TCP").as_deref() == Some(std::ffi::OsStr::new("1"))
    })
}

fn make(r: &Req) -> Result<Outcome> {
    let kind = r.arg(1) as i32;
    if !valid_kind(kind) || !matches!(r.arg(2) as i32, 0 | libc::IPPROTO_TCP) {
        return Err(libc::EPROTONOSUPPORT);
    }
    r.valid()?;
    let reg = registry()?;
    if !reg.alive.load(Ordering::Acquire) {
        return Err(libc::EIO);
    }
    let (guest, peer, filler) = pair_gate(kind)?;
    let id = cookie(&guest)?;
    reg.track(&guest, id)?;
    let mut sockets = reg.sockets.lock().map_err(|_| libc::EIO)?;
    if sockets.len() >= MAX_SOCKETS {
        return Err(libc::EMFILE);
    }
    sockets.insert(
        id,
        Arc::new(Record {
            state: Mutex::new(State::New { peer, filler }),
            changed: Condvar::new(),
            reuse: AtomicBool::new(false),
            family: r.arg(0) as i32,
            v6_only: AtomicBool::new(false),
        }),
    );
    drop(sockets);
    reg.wake();
    Ok(Outcome::Fd {
        fd: guest.into_raw_fd(),
        cloexec: kind & libc::SOCK_CLOEXEC != 0,
    })
}

fn connect(r: &Req, id: u64, fd: OwnedFd, record: Arc<Record>) -> Result<Outcome> {
    let requested = read_address(r, record.family)?;
    if requested.port() == 0 {
        return Err(libc::EINVAL);
    }
    if local_enabled() && requested.is_loopback() {
        if record.family == libc::AF_INET6
            && requested.is_v4_loopback()
            && record.v6_only.load(Ordering::Acquire)
        {
            return Err(libc::ENETUNREACH);
        }
        return connect_local(r, id, &record, requested);
    }
    // IPv6 exists only in this private local namespace. No IPv6 connection
    // can reach the Controller or Android, including mapped public addresses.
    let Address::V4(ip, p) = requested else {
        return Err(libc::EACCES);
    };
    let port = p.to_be_bytes();
    let destination = [ip[0], ip[1], ip[2], ip[3], port[0], port[1]];
    if !registry()?.alive.load(Ordering::Acquire) {
        return Err(libc::EIO);
    }
    let flags = sys::check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) } as i64)?;
    let blocking = flags as i32 & libc::O_NONBLOCK == 0;
    r.valid()?;
    let mut state = record.state.lock().map_err(|_| libc::EIO)?;
    if !matches!(*state, State::New { .. }) {
        return Err(match &*state {
            State::Pending { .. } => libc::EALREADY,
            State::Connected { .. } | State::LocalConnected { .. } => libc::EISCONN,
            State::Failed { error, .. } => {
                if *error == 0 {
                    libc::ECONNABORTED
                } else {
                    *error
                }
            }
            _ => libc::ECONNRESET,
        });
    }
    let old = std::mem::replace(&mut *state, State::Closed);
    if let State::New { peer, filler } = old {
        match Handshake::start(destination) {
            Ok(handshake) => {
                *state = State::Pending {
                    peer,
                    filler,
                    handshake,
                }
            }
            Err(error) => {
                *state = State::Failed { error };
                return Err(error);
            }
        }
    }
    // Keeping a duplicate of the guest endpoint here would prevent closure
    // detection while an asynchronous connection is outstanding.
    drop(fd);
    registry()?.wake();
    if !blocking {
        return Err(libc::EINPROGRESS);
    }
    r.taken();
    loop {
        match &*state {
            State::Connected { .. } => return Ok(Outcome::Value(Ok(0))),
            State::Failed { error, .. } => {
                let e = *error;
                if let Ok(fd) = duplicate(r) {
                    let _ = clear_native_error(&fd);
                }
                *state = State::Failed { error: 0 };
                registry()?.wake();
                return Err(e);
            }
            State::Closed => return Err(libc::ECONNRESET),
            _ => {}
        }
        r.valid()?;
        state = record
            .changed
            .wait_timeout(state, Duration::from_millis(100))
            .map_err(|_| libc::EIO)?
            .0;
    }
}

fn get_option(r: &Req, fd: &OwnedFd, record: &Record) -> Result<Outcome> {
    let level = r.arg(1) as i32;
    let opt = r.arg(2) as i32;
    if level != libc::SOL_SOCKET
        && !(dns_enabled() && level == libc::IPPROTO_TCP && opt == libc::TCP_NODELAY)
        && !(local_enabled()
            && record.family == libc::AF_INET6
            && level == libc::IPPROTO_IPV6
            && opt == libc::IPV6_V6ONLY)
    {
        return Err(libc::ENOPROTOOPT);
    }
    let mut state = record.state.lock().map_err(|_| libc::EIO)?;
    let value = match (level, opt) {
        (libc::IPPROTO_TCP, libc::TCP_NODELAY) => 1,
        (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) => record.v6_only.load(Ordering::Acquire) as i32,
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE) if dns_enabled() => 0,
        (libc::SOL_SOCKET, libc::SO_REUSEADDR) if local_enabled() => {
            record.reuse.load(Ordering::Acquire) as i32
        }
        (libc::SOL_SOCKET, libc::SO_ACCEPTCONN) if local_enabled() => {
            matches!(*state, State::Listening { .. }) as i32
        }
        (libc::SOL_SOCKET, libc::SO_ERROR) => match &*state {
            State::Failed { error } => *error,
            _ => 0,
        },
        (libc::SOL_SOCKET, libc::SO_DOMAIN) => record.family,
        (libc::SOL_SOCKET, libc::SO_TYPE) => libc::SOCK_STREAM,
        (libc::SOL_SOCKET, libc::SO_PROTOCOL) => libc::IPPROTO_TCP,
        _ => return Err(libc::ENOPROTOOPT),
    };
    let room = u32::from_ne_bytes(r.read(r.arg(4), 4)?.try_into().map_err(|_| libc::EFAULT)?) as usize;
    let n = room.min(4);
    r.valid()?;
    r.write(r.arg(3), &value.to_ne_bytes()[..n])?;
    r.write(r.arg(4), &(n as u32).to_ne_bytes())?;
    if level == libc::SOL_SOCKET && opt == libc::SO_ERROR && value != 0 {
        // The discarded artificial send queue may set a Unix ECONNRESET.
        // Consume that private implementation error when the virtual one
        // is consumed, so a second SO_ERROR does not observe it.
        clear_native_error(fd)?;
        *state = State::Failed { error: 0 };
        registry()?.wake();
    }
    Ok(Outcome::Value(Ok(0)))
}

fn set_option(r: &Req, record: &Record) -> Result<Outcome> {
    if !dns_enabled() {
        return Err(libc::ENOPROTOOPT);
    }
    let level = r.arg(1) as i32;
    let opt = r.arg(2) as i32;
    if local_enabled()
        && record.family == libc::AF_INET6
        && level == libc::IPPROTO_IPV6
        && opt == libc::IPV6_V6ONLY
    {
        if r.arg(4) < 4 {
            return Err(libc::EINVAL);
        }
        let value = i32::from_ne_bytes(r.read(r.arg(3), 4)?.try_into().map_err(|_| libc::EFAULT)?);
        let state = record.state.lock().map_err(|_| libc::EIO)?;
        if !matches!(*state, State::New { .. }) {
            return Err(libc::EINVAL);
        }
        r.valid()?;
        record.v6_only.store(value != 0, Ordering::Release);
        return Ok(Outcome::Value(Ok(0)));
    }
    if local_enabled() && level == libc::SOL_SOCKET && opt == libc::SO_REUSEADDR {
        if r.arg(4) < 4 {
            return Err(libc::EINVAL);
        }
        let value = i32::from_ne_bytes(r.read(r.arg(3), 4)?.try_into().map_err(|_| libc::EFAULT)?);
        r.valid()?;
        // Port ownership remains exclusive; no SO_REUSEPORT sharing.
        record.reuse.store(value != 0, Ordering::Release);
        return Ok(Outcome::Value(Ok(0)));
    }
    if !matches!(
        (level, opt),
        (libc::IPPROTO_TCP, libc::TCP_NODELAY) | (libc::SOL_SOCKET, libc::SO_KEEPALIVE)
    ) {
        return Err(libc::ENOPROTOOPT);
    }
    if r.arg(4) < 4 {
        return Err(libc::EINVAL);
    }
    let value = i32::from_ne_bytes(r.read(r.arg(3), 4)?.try_into().map_err(|_| libc::EFAULT)?);
    // Real Controller sockets are always TCP_NODELAY and never keepalive.
    // Permit only requests coinciding with these actual remote settings.
    if (level == libc::IPPROTO_TCP && value != 0) || (level == libc::SOL_SOCKET && value == 0) {
        r.valid()?;
        Ok(Outcome::Value(Ok(0)))
    } else {
        Err(libc::ENOPROTOOPT)
    }
}

fn get_name(r: &Req, record: &Record, remote: bool) -> Result<Outcome> {
    let state = record.state.lock().map_err(|_| libc::EIO)?;
    let addr = match &*state {
        State::LocalConnected { local, remote: other } => {
            if remote {
                *other
            } else {
                *local
            }
        }
        State::Bound { address, .. } | State::Listening { address, .. } if !remote => *address,
        State::Connected { destination, .. } if remote => Address::from_ipv4_bytes(*destination),
        _ if remote => return Err(libc::ENOTCONN),
        _ => Address::wildcard(record.family, 0),
    };
    write_address(r, addr)?;
    Ok(Outcome::Value(Ok(0)))
}

/// Handles opt-in unscoped IPv4 and strictly guest-local IPv6 stream sockets.
pub(crate) fn dispatch(r: &Req, nr: i64) -> Option<Result<Outcome>> {
    if !enabled() {
        return None;
    }
    if nr == SOCKET {
        return (r.arg(0) as i32 == libc::AF_INET || (local_enabled() && r.arg(0) as i32 == libc::AF_INET6))
            .then(|| make(r));
    }
    if !matches!(
        nr,
        CONNECT | GETSOCKOPT | SETSOCKOPT | BIND | LISTEN | GETSOCKNAME | GETPEERNAME | ACCEPT | ACCEPT4
    ) {
        return None;
    }
    // Cookie lookup only when present, never on ordinary reads or writes.
    let fd = duplicate(r).ok()?;
    let id = cookie(&fd).ok()?;
    let reg = REGISTRY.get()?.as_ref()?;
    let record = reg.get(id)?;
    Some(match nr {
        CONNECT => connect(r, id, fd, record),
        GETSOCKOPT => get_option(r, &fd, &record),
        // General buffer resizing and arbitrary socket options remain unsupported.
        SETSOCKOPT => set_option(r, &record),
        BIND => bind_local(r, id, &record),
        LISTEN => listen_local(r, id, &record),
        ACCEPT | ACCEPT4 => accept_local(r, id, &fd, if nr == ACCEPT4 { r.arg(3) as i32 } else { 0 }),
        GETSOCKNAME => get_name(r, &record, false),
        GETPEERNAME => get_name(r, &record, true),
        _ => Err(libc::ENOSYS),
    })
}
