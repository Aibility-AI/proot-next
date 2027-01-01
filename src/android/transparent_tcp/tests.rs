//! Regression fixtures for virtual TCP address policy and kernel readiness.

use super::address::{Address, LOOPBACK, LOOPBACK6, MAPPED_LOOPBACK};
use super::broker::{Handshake, socks_error};
use super::registry::{Record, Registry, State, registry};
use super::stream::{cookie, drain_gate, pair_gate};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, atomic::AtomicBool};
use std::time::{Duration, Instant};
#[test]
fn local_address_family_matrix() {
    let v4 = Address::V4(LOOPBACK, 8000);
    let v6 = Address::V6(LOOPBACK6, 8000);
    let mapped = Address::V6(MAPPED_LOOPBACK, 8000);
    let wild6 = Address::wildcard(libc::AF_INET6, 8000);
    let wild4 = Address::wildcard(libc::AF_INET, 8000);
    assert!(wild6.accepts(v4, false) && wild6.accepts(mapped, false) && wild6.accepts(v6, false));
    assert!(!wild6.accepts(v4, true) && wild6.accepts(v6, true));
    assert!(wild4.accepts(mapped, false) && !wild4.accepts(v6, false));
    assert!(!v6.accepts(v4, false) && !Address::V6([2; 16], 8000).is_loopback());
    assert_eq!(
        v4.loopback_as(libc::AF_INET6, 49152),
        Address::V6(MAPPED_LOOPBACK, 49152)
    );
}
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
            handshake: Handshake::fixture(upstream.into()),
        }),
        changed: Condvar::new(),
        reuse: AtomicBool::new(false),
        family: libc::AF_INET,
        v6_only: AtomicBool::new(false),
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
