//! Guest-local TCP port binding, bounded listener queues and deferred accept.

use super::address::{Address, read_address, write_address};
use super::local_enabled;
use super::registry::{MAX_SOCKETS, Record, Registry, State, registry};
use super::stream::{cookie, dead_peer, drain_gate};
use crate::android::socket::duplicate;
use crate::sys::{self, Result};
use crate::syscall::notify::{DeferredReq, Outcome, Req};
use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::{
    Arc, Condvar, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};

const MAX_BACKLOG: usize = 64;
const MAX_ACCEPT_WAITERS: usize = 32;

pub(super) struct Incoming {
    endpoint: OwnedFd,
    source: Address,
    destination: Address,
}

pub(super) struct WaitingAccept {
    pub(super) request: DeferredReq,
    pub(super) listener: u64,
    pub(super) flags: i32,
}

pub(super) fn bind_local(r: &Req, id: u64, record: &Record) -> Result<Outcome> {
    if !local_enabled() {
        return Err(libc::EOPNOTSUPP);
    }
    let requested = read_address(r, record.family)?;
    let p = requested.port();
    // Wildcard means the virtual namespace only. Neither DNS nor protected
    // low ports can become listeners. Never bind an Android INET socket.
    if !requested.bindable() {
        return Err(libc::EADDRNOTAVAIL);
    }
    if p != 0 && p < 1024 {
        return Err(libc::EACCES);
    }
    let reg = registry()?;
    let mut state = record.state.lock().map_err(|_| libc::EIO)?;
    if !matches!(*state, State::New { .. }) {
        return Err(libc::EINVAL);
    }
    r.valid()?;
    let p = reg.reserve_port(id, p)?;
    let State::New { peer, .. } = std::mem::replace(&mut *state, State::Closed) else {
        unreachable!()
    };
    *state = State::Bound {
        peer,
        address: requested.with_port(p),
    };
    reg.wake();
    Ok(Outcome::Value(Ok(0)))
}

pub(super) fn listen_local(r: &Req, id: u64, record: &Arc<Record>) -> Result<Outcome> {
    if !local_enabled() {
        return Err(libc::EOPNOTSUPP);
    }
    let reg = registry()?;
    let mut state = record.state.lock().map_err(|_| libc::EIO)?;
    let backlog = (r.arg(1) as i32).clamp(1, MAX_BACKLOG as i32) as usize;
    r.valid()?;
    if let State::Listening { backlog: current, .. } = &mut *state {
        *current = backlog;
        return Ok(Outcome::Value(Ok(0)));
    }
    if matches!(*state, State::New { .. }) {
        let p = reg.reserve_port(id, 0)?;
        let State::New { peer, .. } = std::mem::replace(&mut *state, State::Closed) else {
            unreachable!()
        };
        *state = State::Bound {
            peer,
            address: Address::wildcard(record.family, p),
        };
    }
    publish_listener(reg, id, record, &mut state, backlog)?;
    reg.wake();
    Ok(Outcome::Value(Ok(0)))
}

pub(super) fn publish_listener(
    reg: &Registry,
    id: u64,
    record: &Arc<Record>,
    state: &mut State,
    backlog: usize,
) -> Result<()> {
    let State::Bound { address, peer } = &*state else {
        return Err(libc::EINVAL);
    };
    let owner = reg
        .ports
        .lock()
        .map_err(|_| libc::EIO)?
        .get(&address.port())
        .copied();
    if owner != Some(id) || dead_peer(peer) || !reg.live_ids()?.contains(&id) {
        return Err(libc::EBADF);
    }
    let State::Bound { peer, address } = std::mem::replace(state, State::Closed) else {
        unreachable!()
    };
    // Claim while the listener state is held, before publication to any
    // browser request. An earlier bind alone is not authorization.
    reg.browser_approval.claim(address.port(), id, record);
    *state = State::Listening {
        peer,
        address,
        backlog,
        queue: VecDeque::new(),
    };
    Ok(())
}

pub(super) fn connect_local(r: &Req, id: u64, record: &Record, dest: Address) -> Result<Outcome> {
    let reg = registry()?;
    if dest.port() < 1024 {
        return Err(libc::EACCES);
    }
    let target = reg
        .ports
        .lock()
        .map_err(|_| libc::EIO)?
        .get(&dest.port())
        .copied()
        .ok_or(libc::ECONNREFUSED)?;
    if target == id {
        return Err(libc::EINVAL);
    }
    let server = reg.get(target).ok_or(libc::ECONNREFUSED)?;
    let mut client_state = record.state.lock().map_err(|_| libc::EIO)?;
    if !matches!(*client_state, State::New { .. }) {
        return Err(libc::EISCONN);
    }
    let mut server_state = server.state.lock().map_err(|_| libc::EIO)?;
    let State::Listening {
        peer: signal,
        address: bound,
        backlog,
        queue,
    } = &mut *server_state
    else {
        return Err(libc::ECONNREFUSED);
    };
    if !bound.accepts(dest, server.v6_only.load(Ordering::Acquire)) || dead_peer(signal) {
        return Err(libc::ECONNREFUSED);
    }
    if queue.len() >= *backlog {
        return Err(libc::EAGAIN);
    }
    r.valid()?;
    let client_port = reg.reserve_port(id, 0)?;
    let source = dest.loopback_as(record.family, client_port);
    let accepted_source = dest.loopback_as(server.family, client_port);
    let accepted_dest = dest.loopback_as(server.family, dest.port());
    let State::New { peer, filler } = std::mem::replace(&mut *client_state, State::Closed) else {
        unreachable!()
    };
    if let Err(e) = drain_gate(&peer, filler) {
        reg.release_port(id);
        *client_state = State::Failed { error: e };
        return Err(e);
    }
    let n = unsafe {
        libc::send(
            signal.as_raw_fd(),
            [1u8].as_ptr().cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n != 1 {
        reg.release_port(id);
        *client_state = State::Failed {
            error: libc::ECONNREFUSED,
        };
        return Err(libc::ECONNREFUSED);
    }
    queue.push_back(Incoming {
        endpoint: peer,
        source: accepted_source,
        destination: accepted_dest,
    });
    *client_state = State::LocalConnected {
        local: source,
        remote: dest,
    };
    reg.wake();
    Ok(Outcome::Value(Ok(0)))
}

/// Browser-local streams are revoked when the approved listening socket
/// closes. The lease does not hold any guest descriptor.
pub(in crate::android) struct BrowserLocalLease(Weak<Record>);
impl BrowserLocalLease {
    pub(in crate::android) fn live(&self) -> bool {
        let Some(record) = self.0.upgrade() else {
            return false;
        };
        let Ok(state) = record.state.lock() else {
            return false;
        };
        let State::Listening { peer, .. } = &*state else {
            return false;
        };
        let mut pollfd = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut pollfd, 1, 0) };
        n >= 0 && pollfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0
    }
}

/// Open a byte-only browser stream to the first approved virtual listener.
/// No actual INET socket or Android localhost lookup occurs.
pub(in crate::android) fn open_browser_local(port: u16) -> Result<(OwnedFd, BrowserLocalLease)> {
    open_browser_local_on(registry()?, port)
}

pub(super) fn open_browser_local_on(reg: &Registry, port: u16) -> Result<(OwnedFd, BrowserLocalLease)> {
    if !reg.alive.load(Ordering::Acquire) {
        return Err(libc::EIO);
    }
    let dest = Address::V4([127, 0, 0, 1], port);
    let (target, server) = reg.browser_approval.target(port)?;
    // Confirm identity and current namespace ownership. Never retarget the
    // approval if the numerical port is subsequently reused.
    let owner = reg.ports.lock().map_err(|_| libc::EIO)?.get(&port).copied();
    if owner != Some(target)
        || !reg
            .get(target)
            .is_some_and(|current| Arc::ptr_eq(&server, &current))
    {
        return Err(libc::ECONNREFUSED);
    }
    let mut server_state = server.state.lock().map_err(|_| libc::EIO)?;
    let State::Listening {
        peer: signal,
        address: bound,
        backlog,
        queue,
    } = &mut *server_state
    else {
        return Err(libc::ECONNREFUSED);
    };
    if !bound.accepts(dest, server.v6_only.load(Ordering::Acquire))
        || dead_peer(signal)
        || !reg.live_ids()?.contains(&target)
    {
        return Err(libc::ECONNREFUSED);
    }
    if queue.len() >= *backlog {
        return Err(libc::EAGAIN);
    }
    let mut sockets = reg.sockets.lock().map_err(|_| libc::EIO)?;
    if sockets.len() >= MAX_SOCKETS {
        return Err(libc::EMFILE);
    }
    let mut raw = [0i32; 2];
    sys::check(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
            raw.as_mut_ptr(),
        )
    } as i64)?;
    let client = unsafe { OwnedFd::from_raw_fd(raw[0]) };
    let endpoint = unsafe { OwnedFd::from_raw_fd(raw[1]) };
    let id = cookie(&client)?;
    reg.track(&client, id)?;
    let source_port = reg.reserve_port(id, 0)?;
    let n = unsafe {
        libc::send(
            signal.as_raw_fd(),
            [1u8].as_ptr().cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n != 1 {
        reg.release_port(id);
        return Err(libc::ECONNREFUSED);
    }
    queue.push_back(Incoming {
        endpoint,
        source: dest.loopback_as(server.family, source_port),
        destination: dest.loopback_as(server.family, port),
    });
    sockets.insert(
        id,
        Arc::new(Record {
            state: Mutex::new(State::LocalConnected {
                local: Address::V4([127, 0, 0, 1], source_port),
                remote: dest,
            }),
            changed: Condvar::new(),
            reuse: AtomicBool::new(false),
            family: libc::AF_INET,
            v6_only: AtomicBool::new(false),
        }),
    );
    drop(sockets);
    reg.wake();
    Ok((client, BrowserLocalLease(Arc::downgrade(&server))))
}

pub(super) fn try_accept(r: &Req, id: u64, flags: i32, reg: &Registry) -> Result<Outcome> {
    let fd = duplicate(r)?;
    if cookie(&fd)? != id {
        return Err(libc::EBADF);
    }
    let record = reg.get(id).ok_or(libc::EBADF)?;
    let mut state = record.state.lock().map_err(|_| libc::EIO)?;
    let State::Listening { queue, .. } = &mut *state else {
        return Err(libc::EINVAL);
    };
    let incoming = queue.front().ok_or(libc::EAGAIN)?;
    let mut sockets = reg.sockets.lock().map_err(|_| libc::EIO)?;
    if sockets.len() >= MAX_SOCKETS {
        return Err(libc::EMFILE);
    }
    r.valid()?;
    if r.arg(1) != 0 {
        write_address(r, incoming.source)?;
    }
    let new_id = cookie(&incoming.endpoint)?;
    let status =
        sys::check(unsafe { libc::fcntl(incoming.endpoint.as_raw_fd(), libc::F_GETFL) } as i64)? as i32;
    let new_status = if flags & libc::SOCK_NONBLOCK != 0 {
        status | libc::O_NONBLOCK
    } else {
        status & !libc::O_NONBLOCK
    };
    sys::check(unsafe { libc::fcntl(incoming.endpoint.as_raw_fd(), libc::F_SETFL, new_status) } as i64)?;
    reg.track(&incoming.endpoint, new_id)?;
    let mut token = 0u8;
    // A listener's readiness byte is solely a wake-up; its queue is the
    // authority. A caller that reads from its own listener cannot escape it.
    let n = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            (&mut token as *mut u8).cast(),
            1,
            libc::MSG_DONTWAIT,
        )
    };
    if n != 1 || token != 1 {
        queue.pop_front();
        return Err(libc::ECONNABORTED);
    }
    let incoming = queue.pop_front().unwrap();
    sockets.insert(
        new_id,
        Arc::new(Record {
            state: Mutex::new(State::LocalConnected {
                local: incoming.destination,
                remote: incoming.source,
            }),
            changed: Condvar::new(),
            reuse: AtomicBool::new(false),
            family: incoming.destination.family(),
            v6_only: AtomicBool::new(record.v6_only.load(Ordering::Acquire)),
        }),
    );
    Ok(Outcome::Fd {
        fd: incoming.endpoint.into_raw_fd(),
        cloexec: flags & libc::SOCK_CLOEXEC != 0,
    })
}

pub(super) fn accept_local(r: &Req, id: u64, fd: &OwnedFd, flags: i32) -> Result<Outcome> {
    if !local_enabled() {
        return Err(libc::EOPNOTSUPP);
    }
    if flags & !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) != 0 {
        return Err(libc::EINVAL);
    }
    let reg = registry()?;
    match try_accept(r, id, flags, reg) {
        Err(libc::EAGAIN) => {
            let status = sys::check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) } as i64)? as i32;
            if status & libc::O_NONBLOCK != 0 {
                return Err(libc::EAGAIN);
            }
            // A bounded queue serves waiting accept calls from the existing
            // reactor; no notification worker or extra thread is held.
            let mut accepts = reg.accepts.lock().map_err(|_| libc::EIO)?;
            if !reg.alive.load(Ordering::Acquire) {
                return Err(libc::EIO);
            }
            if accepts.len() >= MAX_ACCEPT_WAITERS {
                return Err(libc::EAGAIN);
            }
            accepts.push(WaitingAccept {
                request: DeferredReq::new(r),
                listener: id,
                flags,
            });
            reg.wake();
            Ok(Outcome::Replied)
        }
        other => other,
    }
}
