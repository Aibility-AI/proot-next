//! Bounded SOCKS5 negotiation for the explicitly approved guest-local port.
//! Browser-side authentication remains no-auth on the private UID-bound
//! socket. Normal destinations continue through the original Controller.
use super::transparent_tcp::{BrowserLocalLease, open_browser_local};
use crate::sys;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Greeting,
    Methods,
    BrowserHello,
    RequestHead,
    DomainLength,
    RequestTail,
    RemoteHello,
    RemoteHelloReply,
    RemoteRequest,
    LocalReply,
    RejectReply,
}

pub(super) enum Progress {
    Pending,
    Ready,
    Close,
}

pub(super) struct BrowserRoute {
    phase: Phase,
    buf: Vec<u8>,
    wanted: usize,
    written: usize,
    request: Vec<u8>,
    port: u16,
    reject: u8,
    expires: Instant,
    pub(super) local_lease: Option<BrowserLocalLease>,
}

fn approved_request(q: &[u8], approved: u16) -> bool {
    let expected = approved.to_be_bytes();
    match q {
        [5, 1, 0, 1, 127, 0, 0, 1, a, b] => [*a, *b] == expected,
        [5, 1, 0, 3, 9, host @ .., a, b] => host == b"127.0.0.1" && [*a, *b] == expected,
        _ => false,
    }
}

impl BrowserRoute {
    pub(super) fn new(port: u16) -> Self {
        Self {
            phase: Phase::Greeting,
            buf: Vec::with_capacity(262),
            wanted: 2,
            written: 0,
            request: Vec::new(),
            port,
            reject: 1,
            expires: Instant::now() + Duration::from_secs(12),
            local_lease: None,
        }
    }
    pub(super) fn pollfd(&self, left: &OwnedFd, right: &OwnedFd) -> libc::pollfd {
        let (fd, events) = match self.phase {
            Phase::Greeting
            | Phase::Methods
            | Phase::RequestHead
            | Phase::DomainLength
            | Phase::RequestTail => (left, libc::POLLIN),
            Phase::BrowserHello | Phase::LocalReply | Phase::RejectReply => (left, libc::POLLOUT),
            Phase::RemoteHello | Phase::RemoteRequest => (right, libc::POLLOUT),
            Phase::RemoteHelloReply => (right, libc::POLLIN),
        };
        libc::pollfd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
        }
    }
    fn read_to(&mut self, fd: &OwnedFd) -> Result<bool, ()> {
        if self.wanted > 262 || self.buf.len() > self.wanted {
            return Err(());
        }
        while self.buf.len() < self.wanted {
            let mut b = [0u8; 262];
            let n = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    b.as_mut_ptr().cast(),
                    self.wanted - self.buf.len(),
                )
            };
            if n > 0 {
                self.buf.extend_from_slice(&b[..n as usize]);
            } else if n == 0 {
                return Err(());
            } else if sys::errno() == libc::EINTR {
                continue;
            } else if sys::errno() == libc::EAGAIN {
                return Ok(false);
            } else {
                return Err(());
            }
        }
        Ok(true)
    }
    fn send(&mut self, fd: &OwnedFd, bytes: &[u8]) -> Result<bool, ()> {
        while self.written < bytes.len() {
            let n = unsafe {
                libc::send(
                    fd.as_raw_fd(),
                    bytes[self.written..].as_ptr().cast(),
                    bytes.len() - self.written,
                    libc::MSG_NOSIGNAL,
                )
            };
            if n > 0 {
                self.written += n as usize;
            } else if n < 0 && sys::errno() == libc::EINTR {
                continue;
            } else if n < 0 && sys::errno() == libc::EAGAIN {
                return Ok(false);
            } else {
                return Err(());
            }
        }
        self.written = 0;
        Ok(true)
    }
    fn advance(&mut self, left: &OwnedFd, right: &mut OwnedFd) -> Result<Progress, ()> {
        if Instant::now() >= self.expires {
            return Err(());
        }
        // Each phase consumes bounded bytes exactly, so no application bytes
        // are lost or treated as a second SOCKS request.
        loop {
            match self.phase {
                Phase::Greeting => {
                    if !self.read_to(left)? {
                        return Ok(Progress::Pending);
                    }
                    if self.buf[0] != 5 || self.buf[1] == 0 {
                        return Err(());
                    }
                    self.wanted = 2 + self.buf[1] as usize;
                    self.phase = Phase::Methods;
                }
                Phase::Methods => {
                    if !self.read_to(left)? {
                        return Ok(Progress::Pending);
                    }
                    if !self.buf[2..].contains(&0) {
                        return Err(());
                    }
                    self.phase = Phase::BrowserHello;
                }
                Phase::BrowserHello => {
                    if !self.send(left, &[5, 0])? {
                        return Ok(Progress::Pending);
                    }
                    self.buf.clear();
                    self.wanted = 4;
                    self.phase = Phase::RequestHead;
                }
                Phase::RequestHead => {
                    if !self.read_to(left)? {
                        return Ok(Progress::Pending);
                    }
                    if self.buf[..3] != [5, 1, 0] {
                        return Err(());
                    }
                    match self.buf[3] {
                        1 => {
                            self.wanted = 10;
                            self.phase = Phase::RequestTail;
                        }
                        4 => {
                            self.wanted = 22;
                            self.phase = Phase::RequestTail;
                        }
                        3 => {
                            self.wanted = 5;
                            self.phase = Phase::DomainLength;
                        }
                        _ => return Err(()),
                    }
                }
                Phase::DomainLength => {
                    if !self.read_to(left)? {
                        return Ok(Progress::Pending);
                    }
                    if self.buf[4] == 0 {
                        return Err(());
                    }
                    self.wanted = 7 + self.buf[4] as usize;
                    self.phase = Phase::RequestTail;
                }
                Phase::RequestTail => {
                    if !self.read_to(left)? {
                        return Ok(Progress::Pending);
                    }
                    if approved_request(&self.buf, self.port) {
                        match open_browser_local(self.port) {
                            Ok((endpoint, lease)) => {
                                *right = endpoint;
                                self.local_lease = Some(lease);
                                self.phase = Phase::LocalReply;
                            }
                            Err(e) => {
                                self.reject = if e == libc::EACCES { 2 } else { 5 };
                                self.phase = Phase::RejectReply;
                            }
                        }
                    } else {
                        self.request = std::mem::take(&mut self.buf);
                        self.phase = Phase::RemoteHello;
                    }
                }
                Phase::RemoteHello => {
                    if !self.send(right, &[5, 1, 0])? {
                        return Ok(Progress::Pending);
                    }
                    self.buf.clear();
                    self.wanted = 2;
                    self.phase = Phase::RemoteHelloReply;
                }
                Phase::RemoteHelloReply => {
                    if !self.read_to(right)? {
                        return Ok(Progress::Pending);
                    }
                    if self.buf != [5, 0] {
                        return Err(());
                    }
                    self.phase = Phase::RemoteRequest;
                }
                Phase::RemoteRequest => {
                    let request = std::mem::take(&mut self.request);
                    let sent = self.send(right, &request)?;
                    self.request = request;
                    if !sent {
                        return Ok(Progress::Pending);
                    }
                    return Ok(Progress::Ready);
                }
                Phase::LocalReply => {
                    if !self.local_lease.as_ref().is_some_and(BrowserLocalLease::live) {
                        return Ok(Progress::Close);
                    }
                    if !self.send(left, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])? {
                        return Ok(Progress::Pending);
                    }
                    return Ok(Progress::Ready);
                }
                Phase::RejectReply => {
                    if !self.send(left, &[5, self.reject, 0, 1, 0, 0, 0, 0, 0, 0])? {
                        return Ok(Progress::Pending);
                    }
                    return Ok(Progress::Close);
                }
            }
        }
    }
    pub(super) fn step(&mut self, left: &OwnedFd, right: &mut OwnedFd) -> Progress {
        self.advance(left, right).unwrap_or(Progress::Close)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_literal_and_approved_port() {
        assert!(approved_request(&[5, 1, 0, 1, 127, 0, 0, 1, 31, 64], 8000));
        let mut name = vec![5, 1, 0, 3, 9];
        name.extend(b"127.0.0.1");
        name.extend([31, 64]);
        assert!(approved_request(&name, 8000));
        for q in [
            vec![5, 1, 0, 1, 127, 0, 0, 1, 31, 65],
            vec![5, 1, 0, 1, 10, 0, 0, 1, 31, 64],
            vec![5, 3, 0, 1, 127, 0, 0, 1, 31, 64],
            vec![5, 1, 0, 1, 127, 0, 0, 2, 31, 64],
        ] {
            assert!(!approved_request(&q, 8000));
        }
        assert!(!approved_request(&name, 8001));
        name.push(0);
        assert!(!approved_request(&name, 8000));
    }
    #[test]
    fn fragmented_public_negotiation_forwards_exact_request() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let (left, mut browser) = UnixStream::pair().unwrap();
        let (right, mut controller) = UnixStream::pair().unwrap();
        left.set_nonblocking(true).unwrap();
        right.set_nonblocking(true).unwrap();
        browser.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        controller.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let left = left.into();
        let mut right = right.into();
        let mut route = BrowserRoute::new(8000);
        browser.write_all(&[5]).unwrap();
        assert!(matches!(route.step(&left, &mut right), Progress::Pending));
        browser.write_all(&[1, 0]).unwrap();
        assert!(matches!(route.step(&left, &mut right), Progress::Pending));
        let mut hello = [0; 2];
        browser.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 0]);
        let q = [
            5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1, 187,
        ];
        for byte in q[..q.len() - 1].iter() {
            browser.write_all(&[*byte]).unwrap();
            assert!(matches!(route.step(&left, &mut right), Progress::Pending));
        }
        browser.write_all(&[q[q.len() - 1]]).unwrap();
        assert!(matches!(route.step(&left, &mut right), Progress::Pending));
        let mut greeting = [0; 3];
        controller.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        controller.write_all(&[5]).unwrap();
        assert!(matches!(route.step(&left, &mut right), Progress::Pending));
        controller.write_all(&[0]).unwrap();
        assert!(matches!(route.step(&left, &mut right), Progress::Ready));
        let mut sent = vec![0; q.len()];
        controller.read_exact(&mut sent).unwrap();
        assert_eq!(sent, q);
    }
}
