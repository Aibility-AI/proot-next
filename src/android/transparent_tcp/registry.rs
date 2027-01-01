//! Socket-cookie registry, virtual port ownership and the shared TCP reactor.

use super::address::Address;
use super::broker::Handshake;
use super::local::{Incoming, WaitingAccept, try_accept};
use super::local_enabled;
use super::stream::{dead_peer, drain_gate};
use crate::android::relay::{BridgeKind, Flow};
use crate::sys::{self, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, Ordering},
};

pub(super) const MAX_SOCKETS: usize = 256;
pub(super) static REGISTRY: OnceLock<Option<Arc<Registry>>> = OnceLock::new();

pub(super) enum State {
    New {
        peer: OwnedFd,
        filler: usize,
    },
    Bound {
        peer: OwnedFd,
        address: Address,
    },
    Listening {
        peer: OwnedFd,
        address: Address,
        backlog: usize,
        queue: VecDeque<Incoming>,
    },
    LocalConnected {
        local: Address,
        remote: Address,
    },
    Pending {
        peer: OwnedFd,
        filler: usize,
        handshake: Handshake,
    },
    Connected {
        flow: Flow,
        destination: [u8; 6],
    },
    Failed {
        error: i32,
    },
    Closed,
}

pub(super) struct Record {
    pub(super) state: Mutex<State>,
    pub(super) changed: Condvar,
    pub(super) reuse: AtomicBool,
    pub(super) family: i32,
    pub(super) v6_only: AtomicBool,
}
// A configured numeric port is a one-use approval, not a reusable namespace
// capability. Bind at the first successful listen and retain the identity
// even after the listener disappears. Weak avoids extending its lifetime.
pub(super) struct BrowserApproval {
    port: Option<u16>,
    listener: OnceLock<(u64, Weak<Record>)>,
}
impl BrowserApproval {
    pub(super) fn new(port: Option<u16>) -> Self {
        Self {
            port,
            listener: OnceLock::new(),
        }
    }
    pub(super) fn claim(&self, port: u16, id: u64, record: &Arc<Record>) {
        if self.port == Some(port) {
            let _ = self.listener.set((id, Arc::downgrade(record)));
        }
    }
    pub(super) fn target(&self, port: u16) -> Result<(u64, Arc<Record>)> {
        if self.port != Some(port) {
            return Err(libc::EACCES);
        }
        let (id, record) = self.listener.get().ok_or(libc::ECONNREFUSED)?;
        Ok((*id, record.upgrade().ok_or(libc::ECONNREFUSED)?))
    }
}
pub(super) struct Registry {
    pub(super) sockets: Mutex<HashMap<u64, Arc<Record>>>,
    wake: OwnedFd,
    lifetime: OwnedFd,
    pub(super) ports: Mutex<HashMap<u16, u64>>,
    pub(super) accepts: Mutex<Vec<WaitingAccept>>,
    pub(super) browser_approval: BrowserApproval,
    pub(super) alive: AtomicBool,
}
impl Registry {
    #[cfg(test)]
    pub(super) fn fixture(port: Option<u16>) -> Self {
        let wake = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        let lifetime = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(wake >= 0 && lifetime >= 0);
        Self {
            sockets: Mutex::new(HashMap::new()),
            wake: unsafe { OwnedFd::from_raw_fd(wake) },
            lifetime: unsafe { OwnedFd::from_raw_fd(lifetime) },
            ports: Mutex::new(HashMap::new()),
            accepts: Mutex::new(Vec::new()),
            browser_approval: BrowserApproval::new(port),
            alive: AtomicBool::new(true),
        }
    }

    pub(super) fn wake(&self) {
        let one = 1u64;
        unsafe {
            libc::write(self.wake.as_raw_fd(), (&one as *const u64).cast(), 8);
        }
    }
    // Linux automatically removes an epoll interest when the last descriptor
    // referring to its open file description closes, including fork/dup and
    // SCM_RIGHTS aliases. Register with no data readiness interest and read
    // only this private epoll's fdinfo to retire terminal socket metadata.
    pub(super) fn track(&self, fd: &OwnedFd, id: u64) -> Result<()> {
        let mut event = libc::epoll_event { events: 0, u64: id };
        sys::check(unsafe {
            libc::epoll_ctl(
                self.lifetime.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                fd.as_raw_fd(),
                &mut event,
            )
        } as i64)?;
        Ok(())
    }
    pub(super) fn live_ids(&self) -> Result<HashSet<u64>> {
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", self.lifetime.as_raw_fd()))
            .map_err(|_| libc::EIO)?;
        let mut live = HashSet::new();
        for line in text.lines().filter(|l| l.starts_with("tfd:")) {
            let data = line
                .split_whitespace()
                .skip_while(|s| *s != "data:")
                .nth(1)
                .ok_or(libc::EIO)?;
            live.insert(u64::from_str_radix(data, 16).map_err(|_| libc::EIO)?);
        }
        Ok(live)
    }
    pub(super) fn get(&self, id: u64) -> Option<Arc<Record>> {
        self.sockets.lock().ok()?.get(&id).cloned()
    }
}

pub(super) fn registry() -> Result<&'static Arc<Registry>> {
    REGISTRY
        .get_or_init(|| {
            let event = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if event < 0 {
                return None;
            }
            let wake = unsafe { OwnedFd::from_raw_fd(event) };
            let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if ep < 0 {
                return None;
            }
            let r = Arc::new(Registry {
                sockets: Mutex::new(HashMap::new()),
                wake,
                lifetime: unsafe { OwnedFd::from_raw_fd(ep) },
                ports: Mutex::new(HashMap::new()),
                accepts: Mutex::new(Vec::new()),
                browser_approval: BrowserApproval::new(crate::android::config::approved_browser_port()),
                alive: AtomicBool::new(true),
            });
            r.live_ids().ok()?;
            let copy = r.clone();
            std::thread::Builder::new()
                .name("wb-tcp-reactor".into())
                .spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reactor(copy.clone())));
                    copy.alive.store(false, Ordering::Release);
                    // A failed reactor must complete every deferred accept,
                    // not leave a guest thread stuck in seccomp notification.
                    for waiting in copy.accepts.lock().unwrap_or_else(|p| p.into_inner()).drain(..) {
                        waiting.request.try_serve(|_| Some(Err(libc::EIO)));
                    }
                    let records: Vec<_> = copy
                        .sockets
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .values()
                        .cloned()
                        .collect();
                    for record in records {
                        *record.state.lock().unwrap_or_else(|p| p.into_inner()) =
                            State::Failed { error: libc::EIO };
                        record.changed.notify_all();
                    }
                })
                .ok()?;
            Some(r)
        })
        .as_ref()
        .ok_or(libc::EIO)
}

fn reactor(r: Arc<Registry>) {
    loop {
        let snapshot: Vec<_> = r
            .sockets
            .lock()
            .unwrap()
            .iter()
            .map(|(id, record)| (*id, record.clone()))
            .collect();
        let mut fds = vec![libc::pollfd {
            fd: r.wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        let mut pending = false;
        let mut live_ids: Option<HashSet<u64>> = None;
        for (id, record) in snapshot {
            let mut state = record.state.lock().unwrap();
            let old = std::mem::replace(&mut *state, State::Closed);
            let next = match old {
                State::New { peer, filler } => {
                    if dead_peer(&peer) {
                        State::Closed
                    } else {
                        fds.push(libc::pollfd {
                            fd: peer.as_raw_fd(),
                            events: 0,
                            revents: 0,
                        });
                        State::New { peer, filler }
                    }
                }
                State::Bound { peer, address } => {
                    if dead_peer(&peer) {
                        State::Closed
                    } else {
                        fds.push(libc::pollfd {
                            fd: peer.as_raw_fd(),
                            events: 0,
                            revents: 0,
                        });
                        State::Bound { peer, address }
                    }
                }
                State::Listening {
                    peer,
                    address,
                    backlog,
                    queue,
                } => {
                    if dead_peer(&peer) {
                        State::Closed
                    } else {
                        fds.push(libc::pollfd {
                            fd: peer.as_raw_fd(),
                            events: 0,
                            revents: 0,
                        });
                        State::Listening {
                            peer,
                            address,
                            backlog,
                            queue,
                        }
                    }
                }
                State::LocalConnected { local, remote } => State::LocalConnected { local, remote },
                State::Pending {
                    peer,
                    filler,
                    mut handshake,
                } => {
                    if dead_peer(&peer) {
                        record.changed.notify_all();
                        State::Closed
                    } else {
                        match handshake.step() {
                            Ok(true) => {
                                if let Err(error) = drain_gate(&peer, filler) {
                                    record.changed.notify_all();
                                    State::Failed { error }
                                } else {
                                    let destination: [u8; 6] = handshake.request[4..].try_into().unwrap();
                                    let flow = Flow::new(peer, handshake.stream, BridgeKind::Socks);
                                    flow.append_pollfds(&mut fds);
                                    record.changed.notify_all();
                                    State::Connected { flow, destination }
                                }
                            }
                            Ok(false) => {
                                pending = true;
                                fds.push(libc::pollfd {
                                    fd: peer.as_raw_fd(),
                                    events: 0,
                                    revents: 0,
                                });
                                fds.push(handshake.poll_fd());
                                State::Pending {
                                    peer,
                                    filler,
                                    handshake,
                                }
                            }
                            Err(error) => {
                                record.changed.notify_all();
                                State::Failed { error }
                            }
                        }
                    }
                }
                State::Connected {
                    mut flow,
                    destination,
                } => {
                    if flow.pump() {
                        flow.append_pollfds(&mut fds);
                        State::Connected { flow, destination }
                    } else {
                        State::Closed
                    }
                }
                State::Failed { error } => State::Failed { error },
                State::Closed => State::Closed,
            };
            let terminal = matches!(
                next,
                State::Closed | State::Failed { .. } | State::LocalConnected { .. }
            );
            *state = next;
            drop(state);
            if terminal {
                pending = true;
                if live_ids.is_none() {
                    match r.live_ids() {
                        Ok(ids) => live_ids = Some(ids),
                        Err(_) => return,
                    }
                }
                if !live_ids.as_ref().unwrap().contains(&id) {
                    r.sockets.lock().unwrap().remove(&id);
                    r.release_port(id);
                }
            }
        }
        if local_enabled() {
            let mut accepts = r.accepts.lock().unwrap();
            accepts.retain(|a| {
                !a.request.try_serve(|req| {
                    let result = try_accept(req, a.listener, a.flags, &r);
                    if matches!(result, Err(libc::EAGAIN)) {
                        None
                    } else {
                        Some(result)
                    }
                })
            });
            pending |= !accepts.is_empty();
        }
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, if pending { 250 } else { 1000 }) };
        if n < 0 && sys::errno() != libc::EINTR {
            return;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut v = 0u64;
            unsafe {
                libc::read(r.wake.as_raw_fd(), (&mut v as *mut u64).cast(), 8);
            }
        }
    }
}

impl Registry {
    pub(super) fn release_port(&self, id: u64) {
        self.ports.lock().unwrap().retain(|_, owner| *owner != id);
    }

    pub(super) fn reserve_port(&self, id: u64, requested: u16) -> Result<u16> {
        let mut ports = self.ports.lock().map_err(|_| libc::EIO)?;
        let live = self.live_ids()?;
        ports.retain(|_, owner| live.contains(owner));
        let port = if requested == 0 {
            (49152..=65535)
                .find(|p| !ports.contains_key(p))
                .ok_or(libc::EADDRNOTAVAIL)?
        } else {
            requested
        };
        if ports.contains_key(&port) {
            return Err(libc::EADDRINUSE);
        }
        ports.insert(port, id);
        Ok(port)
    }
}
