//! Experimental, bounded IPv4 TCP virtualization over the private SOCKS broker.
//!
//! The tracee receives one Unix socketpair endpoint at socket creation. Its
//! send queue is filled before ADDFD, and the peer is drained only after the
//! SOCKS CONNECT success reply. The kernel therefore supplies normal
//! readiness transitions to poll/epoll without replacing the descriptor or
//! mediating ordinary stream I/O. Pre-connect I/O and general socket options
//! are outside this experiment.

use super::config::{broker_pid, socks_path, strict, workbench_mode};
use super::relay::{BridgeKind, Flow};
use super::socket::{duplicate, new_stream, nonblock, peer, unix_address, valid_kind};
use crate::sys::{self, Result};
use crate::syscall::notify::{Outcome, Req};
use crate::syscall::nr::*;
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const MAX_SOCKETS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const SO_COOKIE_LINUX: i32 = 57;
static REGISTRY: OnceLock<Option<Arc<Registry>>> = OnceLock::new();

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

fn broker_command(destination: [u8; 6]) -> u8 {
    if !dns_enabled() {
        return 1;
    }
    if destination == [127, 0, 0, 53, 0, 53] {
        0xf0
    } else {
        0xf1
    }
}

fn cookie(fd: &OwnedFd) -> Result<u64> {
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

fn pair_gate(kind: i32) -> Result<(OwnedFd, OwnedFd, usize)> {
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

fn drain_gate(fd: &OwnedFd, mut remaining: usize) -> Result<()> {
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

#[derive(Clone, Copy)]
enum Phase {
    WriteHello,
    ReadHello,
    WriteRequest,
    ReadReply,
}

struct Handshake {
    stream: OwnedFd,
    phase: Phase,
    offset: usize,
    request: [u8; 10],
    response: [u8; 10],
    deadline: Instant,
}

fn socks_error(code: u8) -> i32 {
    match code {
        2 => libc::EACCES,
        3 => libc::ENETUNREACH,
        4 => libc::EHOSTUNREACH,
        5 => libc::ECONNREFUSED,
        6 => libc::ETIMEDOUT,
        7 => libc::EOPNOTSUPP,
        8 => libc::EAFNOSUPPORT,
        _ => libc::EIO,
    }
}

impl Handshake {
    fn start(destination: [u8; 6]) -> Result<Self> {
        let path = socks_path().ok_or(libc::EACCES)?;
        let address = unix_address(path.as_bytes())?;
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let m = std::fs::symlink_metadata(&path).map_err(|_| libc::EACCES)?;
        if !m.file_type().is_socket() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o777 != 0o600 {
            return Err(libc::EACCES);
        }
        let stream = new_stream()?;
        sys::check(
            unsafe { libc::connect(stream.as_raw_fd(), address.as_ptr().cast(), address.len() as _) } as i64,
        )?;
        let ucred = peer(&stream)?;
        let expected = broker_pid()
            .and_then(|s| s.to_str()?.parse::<i32>().ok())
            .ok_or(libc::EACCES)?;
        if ucred.pid != expected {
            return Err(libc::EACCES);
        }
        let mut request = [5, broker_command(destination), 0, 1, 0, 0, 0, 0, 0, 0];
        request[4..].copy_from_slice(&destination);
        Ok(Self {
            stream,
            phase: Phase::WriteHello,
            offset: 0,
            request,
            response: [0; 10],
            deadline: Instant::now() + HANDSHAKE_TIMEOUT,
        })
    }
    fn poll_fd(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: match self.phase {
                Phase::WriteHello | Phase::WriteRequest => libc::POLLOUT,
                _ => libc::POLLIN,
            },
            revents: 0,
        }
    }
    fn step(&mut self) -> Result<bool> {
        if Instant::now() >= self.deadline {
            return Err(libc::ETIMEDOUT);
        }
        loop {
            let fd = self.stream.as_raw_fd();
            let (n, target) = match self.phase {
                Phase::WriteHello => {
                    let hello = [5u8, 1, 0];
                    (
                        unsafe {
                            libc::send(
                                fd,
                                hello[self.offset..].as_ptr().cast(),
                                hello.len() - self.offset,
                                libc::MSG_NOSIGNAL,
                            )
                        },
                        hello.len(),
                    )
                }
                Phase::ReadHello => (
                    unsafe {
                        libc::read(
                            fd,
                            self.response[self.offset..2].as_mut_ptr().cast(),
                            2 - self.offset,
                        )
                    },
                    2,
                ),
                Phase::WriteRequest => (
                    unsafe {
                        libc::send(
                            fd,
                            self.request[self.offset..].as_ptr().cast(),
                            10 - self.offset,
                            libc::MSG_NOSIGNAL,
                        )
                    },
                    10,
                ),
                Phase::ReadReply => (
                    unsafe {
                        libc::read(
                            fd,
                            self.response[self.offset..].as_mut_ptr().cast(),
                            10 - self.offset,
                        )
                    },
                    10,
                ),
            };
            if n == 0 {
                return Err(libc::ECONNRESET);
            }
            if n < 0 {
                match sys::errno() {
                    libc::EINTR => continue,
                    libc::EAGAIN => return Ok(false),
                    e => return Err(e),
                }
            }
            self.offset += n as usize;
            if self.offset != target {
                continue;
            }
            self.offset = 0;
            self.phase = match self.phase {
                Phase::WriteHello => Phase::ReadHello,
                Phase::ReadHello => {
                    if self.response[..2] != [5, 0] {
                        return Err(libc::EACCES);
                    }
                    Phase::WriteRequest
                }
                Phase::WriteRequest => Phase::ReadReply,
                Phase::ReadReply => {
                    if self.response[0] != 5 || self.response[2] != 0 || self.response[3] != 1 {
                        return Err(libc::EPROTO);
                    }
                    if self.response[1] != 0 {
                        return Err(socks_error(self.response[1]));
                    }
                    return Ok(true);
                }
            };
        }
    }
}

enum State {
    New {
        peer: OwnedFd,
        filler: usize,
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

struct Record {
    state: Mutex<State>,
    changed: Condvar,
}
struct Registry {
    sockets: Mutex<HashMap<u64, Arc<Record>>>,
    wake: OwnedFd,
    lifetime: OwnedFd,
    alive: AtomicBool,
}
impl Registry {
    fn wake(&self) {
        let one = 1u64;
        unsafe {
            libc::write(self.wake.as_raw_fd(), (&one as *const u64).cast(), 8);
        }
    }
    // Linux automatically removes an epoll interest when the last descriptor
    // referring to its open file description closes, including fork/dup and
    // SCM_RIGHTS aliases. Register with no data readiness interest and read
    // only this private epoll's fdinfo to retire terminal socket metadata.
    fn track(&self, fd: &OwnedFd, id: u64) -> Result<()> {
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
    fn live_ids(&self) -> Result<HashSet<u64>> {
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
    fn get(&self, id: u64) -> Option<Arc<Record>> {
        self.sockets.lock().ok()?.get(&id).cloned()
    }
}

fn registry() -> Result<&'static Arc<Registry>> {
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
                alive: AtomicBool::new(true),
            });
            r.live_ids().ok()?;
            let copy = r.clone();
            std::thread::Builder::new()
                .name("wb-tcp-reactor".into())
                .spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reactor(copy.clone())));
                    copy.alive.store(false, Ordering::Release);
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

fn dead_peer(peer: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: peer.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    (unsafe { libc::poll(&mut p, 1, 0) }) > 0
        && p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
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
            let terminal = matches!(next, State::Closed | State::Failed { .. });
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
                }
            }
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
        }),
    );
    drop(sockets);
    reg.wake();
    Ok(Outcome::Fd {
        fd: guest.into_raw_fd(),
        cloexec: kind & libc::SOCK_CLOEXEC != 0,
    })
}

fn connect(r: &Req, fd: OwnedFd, record: Arc<Record>) -> Result<Outcome> {
    if r.arg(2) != 16 {
        return Err(libc::EINVAL);
    }
    let address = r.read(r.arg(1), 16)?;
    if address[..2] != (libc::AF_INET as u16).to_ne_bytes() {
        return Err(libc::EAFNOSUPPORT);
    }
    let port = [address[2], address[3]];
    if port == [0, 0] {
        return Err(libc::EINVAL);
    }
    let destination = [address[4], address[5], address[6], address[7], port[0], port[1]];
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
            State::Connected { .. } => libc::EISCONN,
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

fn clear_native_error(fd: &OwnedFd) -> Result<()> {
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

fn get_option(r: &Req, fd: &OwnedFd, record: &Record) -> Result<Outcome> {
    let level = r.arg(1) as i32;
    let opt = r.arg(2) as i32;
    if level != libc::SOL_SOCKET && !(dns_enabled() && level == libc::IPPROTO_TCP && opt == libc::TCP_NODELAY)
    {
        return Err(libc::ENOPROTOOPT);
    }
    let mut state = record.state.lock().map_err(|_| libc::EIO)?;
    let value = match (level, opt) {
        (libc::IPPROTO_TCP, libc::TCP_NODELAY) => 1,
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE) if dns_enabled() => 0,
        (libc::SOL_SOCKET, libc::SO_ERROR) => match &*state {
            State::Failed { error } => *error,
            _ => 0,
        },
        (libc::SOL_SOCKET, libc::SO_DOMAIN) => libc::AF_INET,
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

fn set_option(r: &Req) -> Result<Outcome> {
    if !dns_enabled() {
        return Err(libc::ENOPROTOOPT);
    }
    let level = r.arg(1) as i32;
    let opt = r.arg(2) as i32;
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
    let mut addr = [0u8; 16];
    addr[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    if remote {
        match &*state {
            State::Connected { destination, .. } => {
                addr[2..4].copy_from_slice(&destination[4..]);
                addr[4..8].copy_from_slice(&destination[..4]);
            }
            _ => return Err(libc::ENOTCONN),
        }
    }
    // SOCKS broker's reply deliberately supplies no real local endpoint.
    let room = u32::from_ne_bytes(r.read(r.arg(2), 4)?.try_into().map_err(|_| libc::EFAULT)?) as usize;
    r.valid()?;
    r.write(r.arg(1), &addr[..room.min(16)])?;
    r.write(r.arg(2), &16u32.to_ne_bytes())?;
    Ok(Outcome::Value(Ok(0)))
}

/// Handles only opt-in unscoped IPv4 sockets; all other calls retain policy.
pub(crate) fn dispatch(r: &Req, nr: i64) -> Option<Result<Outcome>> {
    if !enabled() {
        return None;
    }
    if nr == SOCKET {
        return (r.arg(0) as i32 == libc::AF_INET).then(|| make(r));
    }
    if !matches!(
        nr,
        CONNECT | GETSOCKOPT | SETSOCKOPT | BIND | LISTEN | GETSOCKNAME | GETPEERNAME
    ) {
        return None;
    }
    // Cookie lookup only when present, never on ordinary reads or writes.
    let fd = duplicate(r).ok()?;
    let id = cookie(&fd).ok()?;
    let reg = REGISTRY.get()?.as_ref()?;
    let record = reg.get(id)?;
    Some(match nr {
        CONNECT => connect(r, fd, record),
        GETSOCKOPT => get_option(r, &fd, &record),
        // Buffer resizing and local listeners are not
        // supported by this narrow experiment; do not pretend they worked.
        SETSOCKOPT => set_option(r),
        BIND | LISTEN => Err(libc::EOPNOTSUPP),
        GETSOCKNAME => get_name(r, &record, false),
        GETPEERNAME => get_name(r, &record, true),
        _ => Err(libc::ENOSYS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gate_holds_poll_and_epoll_until_ack() {
        let (a, b, n) = pair_gate(libc::SOCK_NONBLOCK).unwrap();
        let mut p = libc::pollfd {
            fd: a.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut p, 1, 50) }, 0);
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0);
        let ep = unsafe { OwnedFd::from_raw_fd(ep) };
        let mut event = libc::epoll_event {
            events: (libc::EPOLLOUT | libc::EPOLLET) as u32,
            u64: 1,
        };
        assert_eq!(
            unsafe { libc::epoll_ctl(ep.as_raw_fd(), libc::EPOLL_CTL_ADD, a.as_raw_fd(), &mut event) },
            0
        );
        assert_eq!(unsafe { libc::epoll_wait(ep.as_raw_fd(), &mut event, 1, 50) }, 0);
        drain_gate(&b, n).unwrap();
        assert_eq!(unsafe { libc::poll(&mut p, 1, 50) }, 1);
        assert_eq!(unsafe { libc::epoll_wait(ep.as_raw_fd(), &mut event, 1, 50) }, 1);
        assert_ne!(event.events & libc::EPOLLOUT as u32, 0);
    }
    #[test]
    fn cookie_is_shared_by_duplicate_and_not_peer() {
        let (a, b, _) = pair_gate(libc::SOCK_STREAM).unwrap();
        let fd = unsafe { libc::dup(a.as_raw_fd()) };
        assert!(fd >= 0);
        let d = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(cookie(&a).unwrap(), cookie(&d).unwrap());
        assert_ne!(cookie(&a).unwrap(), cookie(&b).unwrap());
    }
    fn simulated(r: &Registry) -> (OwnedFd, std::os::unix::net::UnixStream, Arc<Record>) {
        use std::os::unix::net::UnixStream;
        let (guest, held, filler) = pair_gate(libc::SOCK_NONBLOCK).unwrap();
        let (upstream, server) = UnixStream::pair().unwrap();
        upstream.set_nonblocking(true).unwrap();
        let record = Arc::new(Record {
            state: Mutex::new(State::Pending {
                peer: held,
                filler,
                handshake: Handshake {
                    stream: upstream.into(),
                    phase: Phase::WriteHello,
                    offset: 0,
                    request: [5, 1, 0, 1, 1, 1, 1, 1, 0, 80],
                    response: [0; 10],
                    deadline: Instant::now() + Duration::from_secs(5),
                },
            }),
            changed: Condvar::new(),
        });
        r.track(&guest, cookie(&guest).unwrap()).unwrap();
        r.sockets
            .lock()
            .unwrap()
            .insert(cookie(&guest).unwrap(), record.clone());
        r.wake();
        (guest, server, record)
    }
    fn poll_ready(fd: &OwnedFd, ms: i32) -> i16 {
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN | libc::POLLOUT,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut p, 1, ms) } >= 0);
        p.revents
    }
    fn fixture_hello(server: &mut std::os::unix::net::UnixStream) {
        use std::io::{Read, Write};
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut hello = [0u8; 3];
        server.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        server.write_all(&[5, 0]).unwrap();
        let mut request = [0u8; 10];
        server.read_exact(&mut request).unwrap();
        assert_eq!(request, [5, 1, 0, 1, 1, 1, 1, 1, 0, 80]);
    }
    fn fixture_reply(server: &mut std::os::unix::net::UnixStream, status: u8) {
        use std::io::Write;
        server.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    }
    #[test]
    fn delayed_refused_half_close_and_concurrent_reactor() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let r = registry().unwrap();
        let (guest, mut server, record) = simulated(r);
        fixture_hello(&mut server);
        assert_eq!(poll_ready(&guest, 150), 0);
        fixture_reply(&mut server, 0);
        assert_ne!(poll_ready(&guest, 1000) & libc::POLLOUT, 0);
        assert!(matches!(*record.state.lock().unwrap(), State::Connected { .. }));
        let mut guest: UnixStream = guest.into();
        guest.set_nonblocking(false).unwrap();
        guest.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let payload = vec![0x3b; 16384];
        guest.write_all(&payload).unwrap();
        guest.shutdown(std::net::Shutdown::Write).unwrap();
        let mut received = Vec::new();
        server.read_to_end(&mut received).unwrap();
        assert_eq!(received, payload);
        server.write_all(b"half-close-result").unwrap();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        let mut result = Vec::new();
        guest.read_to_end(&mut result).unwrap();
        assert_eq!(result, b"half-close-result");
        drop(guest);
        drop(server);

        let (guest, mut server, record) = simulated(r);
        fixture_hello(&mut server);
        assert_eq!(poll_ready(&guest, 100), 0);
        fixture_reply(&mut server, 5);
        assert_ne!(poll_ready(&guest, 1000), 0);
        let mut state = record.state.lock().unwrap();
        assert!(matches!(
            *state,
            State::Failed {
                error: libc::ECONNREFUSED,
                ..
            }
        ));
        *state = State::Failed { error: 0 };
        drop(state);
        drop(guest);
        drop(server);
        r.wake();

        // Keep a failed connection's error for the entire open-file lifetime,
        // even if the original fd is gone and only a duplicate survives.
        let (guest, mut server, record) = simulated(r);
        let id = cookie(&guest).unwrap();
        let alias = unsafe { libc::dup(guest.as_raw_fd()) };
        assert!(alias >= 0);
        let alias = unsafe { OwnedFd::from_raw_fd(alias) };
        fixture_hello(&mut server);
        fixture_reply(&mut server, 5);
        assert_ne!(poll_ready(&guest, 1000), 0);
        drop(guest);
        drop(server);
        assert!(r.live_ids().unwrap().contains(&id));
        assert!(matches!(
            *record.state.lock().unwrap(),
            State::Failed {
                error: libc::ECONNREFUSED
            }
        ));
        drop(alias);
        let deadline = Instant::now() + Duration::from_secs(3);
        while r.get(id).is_some() {
            assert!(Instant::now() < deadline, "terminal alias record leaked");
            r.wake();
            std::thread::sleep(Duration::from_millis(10));
        }

        // Controlled fixture has no actual external sockets and deliberately
        // exceeds the Android broker's separate 64-flow production limit.
        let mut flows: Vec<_> = (0..100).map(|_| simulated(r)).collect();
        for (_, server, _) in &mut flows {
            fixture_hello(server);
        }
        for (guest, _, _) in &flows {
            assert_eq!(poll_ready(guest, 0), 0);
        }
        for (_, server, _) in &mut flows {
            fixture_reply(server, 0);
        }
        for (guest, _, _) in &flows {
            assert_ne!(poll_ready(guest, 2000) & libc::POLLOUT, 0);
        }
        for (guest, mut server, _) in flows {
            let mut guest: UnixStream = guest.into();
            guest.set_nonblocking(false).unwrap();
            guest.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            guest.write_all(b"x").unwrap();
            let mut b = [0u8; 1];
            server.read_exact(&mut b).unwrap();
            assert_eq!(b, [b'x']);
            server.write_all(b"y").unwrap();
            guest.read_exact(&mut b).unwrap();
            assert_eq!(b, [b'y']);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !r.sockets.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "reactor socket records leaked");
            r.wake();
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[test]
    fn refusal_has_correct_errno() {
        assert_eq!(socks_error(5), libc::ECONNREFUSED);
        assert_eq!(socks_error(2), libc::EACCES);
    }
}
