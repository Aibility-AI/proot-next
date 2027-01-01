//! Bounded byte-only relay for private BiDi, SOCKS and desktop IPC.

use super::browser_local_proxy::{BrowserRoute, Progress};
use super::socket::nonblock;
use super::transparent_tcp::BrowserLocalLease;
use crate::sys::{self, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::OnceLock;

// A byte-only bridge means SCM_RIGHTS arriving on an external socket cannot
// reach browser code. The tracee gets only locally connected Unix streams.
// The accepted BiDi connection and managed SOCKS/desktop peers use this relay.
pub(super) struct Flow {
    left: OwnedFd,
    right: OwnedFd,
    kind: BridgeKind,
    lr: Vec<u8>,
    rl: Vec<u8>,
    lend: bool,
    rend: bool,
    lw_closed: bool,
    rw_closed: bool,
    last: std::time::Instant,
    browser_route: Option<BrowserRoute>,
    local_lease: Option<BrowserLocalLease>,
}
impl Flow {
    pub(super) fn new(left: OwnedFd, right: OwnedFd, kind: BridgeKind) -> Self {
        Self {
            left,
            right,
            kind,
            lr: Vec::new(),
            rl: Vec::new(),
            lend: false,
            rend: false,
            lw_closed: false,
            rw_closed: false,
            last: std::time::Instant::now(),
            browser_route: None,
            local_lease: None,
        }
    }
    pub(super) fn append_pollfds(&self, fds: &mut Vec<libc::pollfd>) {
        if let Some(route) = &self.browser_route {
            fds.push(route.pollfd(&self.left, &self.right));
            return;
        }
        let left = (if !self.lend && self.lr.len() < 65536 {
            libc::POLLIN
        } else {
            0
        }) | (if !self.rl.is_empty() { libc::POLLOUT } else { 0 });
        let right = (if !self.rend && self.rl.len() < 65536 {
            libc::POLLIN
        } else {
            0
        }) | (if !self.lr.is_empty() { libc::POLLOUT } else { 0 });
        fds.push(libc::pollfd {
            fd: if left == 0 { -1 } else { self.left.as_raw_fd() },
            events: left,
            revents: 0,
        });
        fds.push(libc::pollfd {
            fd: if right == 0 { -1 } else { self.right.as_raw_fd() },
            events: right,
            revents: 0,
        });
    }
    pub(super) fn pump(&mut self) -> bool {
        if let Some(route) = &mut self.browser_route {
            match route.step(&self.left, &mut self.right) {
                Progress::Pending => return true,
                Progress::Close => return false,
                Progress::Ready => {
                    self.local_lease = route.local_lease.take();
                    self.browser_route = None;
                    self.last = std::time::Instant::now();
                }
            }
        }
        // Revoke established streams as well as new opens.
        if self.local_lease.as_ref().is_some_and(|lease| !lease.live()) {
            return false;
        }
        fn forward(src: i32, dst: i32, buf: &mut Vec<u8>, end: &mut bool, closed: &mut bool) -> Result<bool> {
            let mut changed = false;
            if !*end && buf.len() < 65536 {
                let mut bytes = [0u8; 16384];
                let cap = bytes.len().min(65536 - buf.len());
                let n = unsafe { libc::read(src, bytes.as_mut_ptr().cast(), cap) };
                if n > 0 {
                    buf.extend_from_slice(&bytes[..n as usize]);
                    changed = true;
                } else if n == 0 {
                    *end = true;
                    changed = true;
                } else if !matches!(sys::errno(), libc::EAGAIN | libc::EINTR) {
                    return Err(sys::errno());
                }
            }
            if !buf.is_empty() {
                let n = unsafe { libc::send(dst, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) };
                if n > 0 {
                    buf.drain(..n as usize);
                    changed = true;
                } else if n < 0 && !matches!(sys::errno(), libc::EAGAIN | libc::EINTR) {
                    return Err(sys::errno());
                }
            }
            if *end && buf.is_empty() && !*closed {
                unsafe {
                    libc::shutdown(dst, libc::SHUT_WR);
                };
                *closed = true;
            }
            Ok(changed)
        }
        let l = self.left.as_raw_fd();
        let r = self.right.as_raw_fd();
        match (
            forward(l, r, &mut self.lr, &mut self.lend, &mut self.rw_closed),
            forward(r, l, &mut self.rl, &mut self.rend, &mut self.lw_closed),
        ) {
            (Ok(a), Ok(b)) => {
                if a || b {
                    self.last = std::time::Instant::now();
                }
                !(self.lend && self.rend && self.lr.is_empty() && self.rl.is_empty())
                    && ((self.kind != BridgeKind::Socks && !self.lend && !self.rend)
                        || self.last.elapsed() < std::time::Duration::from_secs(120))
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
/// Independent capacity reservation for each managed relay class.
pub(super) enum BridgeKind {
    Socks,
    Bidi,
    Desktop,
}
static SOCKS_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static BIDI_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static DESKTOP_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
impl BridgeKind {
    fn counter(self) -> (&'static std::sync::atomic::AtomicUsize, usize) {
        match self {
            Self::Socks => (&SOCKS_COUNT, 64),
            Self::Bidi => (&BIDI_COUNT, 4),
            Self::Desktop => (&DESKTOP_COUNT, 16),
        }
    }
}
/// Enqueue a bidirectional byte-only bridge on the shared worker.
///
/// # Arguments
/// * `a` - Local stream.
/// * `b` - External stream.
/// * `kind` - Capacity and idle-timeout class.
///
/// # Errors
/// Returns an errno if setup or queueing fails, or the class limit is reached.
pub(super) fn bridge(a: OwnedFd, b: OwnedFd, kind: BridgeKind) -> Result<()> {
    use std::sync::{
        Arc,
        mpsc::{SyncSender, sync_channel},
    };
    static Q: OnceLock<Option<(SyncSender<Flow>, Arc<OwnedFd>)>> = OnceLock::new();
    nonblock(&a)?;
    nonblock(&b)?;
    let (q, wake) = Q
        .get_or_init(|| {
            let event = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
            if event < 0 {
                return None;
            }
            let wake = Arc::new(unsafe { OwnedFd::from_raw_fd(event) });
            let worker = wake.clone();
            let (tx, rx) = sync_channel::<Flow>(84);
            std::thread::Builder::new()
                .name("wb-private-bridge".into())
                .spawn(move || {
                    let mut active: Vec<Flow> = Vec::new();
                    loop {
                        while let Ok(f) = rx.try_recv() {
                            active.push(f);
                        }
                        active.retain_mut(|f| {
                            let live = f.pump();
                            if !live {
                                f.kind
                                    .counter()
                                    .0
                                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                            }
                            live
                        });
                        let mut fds = vec![libc::pollfd {
                            fd: worker.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        }];
                        for f in &active {
                            f.append_pollfds(&mut fds);
                        }
                        let timeout = if active.is_empty() { -1 } else { 1000 };
                        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
                        if n < 0 && sys::errno() != libc::EINTR {
                            break;
                        }
                        if fds[0].revents & libc::POLLIN != 0 {
                            let mut v = 0u64;
                            unsafe {
                                libc::read(worker.as_raw_fd(), (&mut v as *mut u64).cast(), 8);
                            }
                        }
                    }
                })
                .ok()
                .map(|_| (tx, wake))
        })
        .as_ref()
        .ok_or(libc::EIO)?;
    let (counter, max) = kind.counter();
    if counter
        .fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |v| (v < max).then_some(v + 1),
        )
        .is_err()
    {
        return Err(libc::EMFILE);
    }
    let mut flow = Flow::new(a, b, kind);
    if kind == BridgeKind::Socks
        && let Some(port) = super::config::approved_browser_port()
    {
        flow.browser_route = Some(BrowserRoute::new(port));
    }
    if q.try_send(flow).is_err() {
        counter.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return Err(libc::EIO);
    }
    let one = 1u64;
    unsafe {
        libc::write(wake.as_raw_fd(), (&one as *const u64).cast(), 8);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    fn pair() -> (OwnedFd, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        (a.into(), b)
    }
    #[test]
    fn browsing_saturation_cannot_consume_bidi_reservation() {
        let mut peers = Vec::new();
        for _ in 0..64 {
            let (a, aa) = pair();
            let (b, bb) = pair();
            bridge(a, b, BridgeKind::Socks).unwrap();
            peers.push((aa, bb));
        }
        let (a, _aa) = pair();
        let (b, _bb) = pair();
        assert_eq!(bridge(a, b, BridgeKind::Socks), Err(libc::EMFILE));
        for _ in 0..4 {
            let (a, aa) = pair();
            let (b, bb) = pair();
            bridge(a, b, BridgeKind::Bidi).unwrap();
            peers.push((aa, bb));
        }
        let (a, _aa) = pair();
        let (b, _bb) = pair();
        assert_eq!(bridge(a, b, BridgeKind::Bidi), Err(libc::EMFILE));
        drop(peers);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while SOCKS_COUNT.load(std::sync::atomic::Ordering::Acquire) != 0
            || BIDI_COUNT.load(std::sync::atomic::Ordering::Acquire) != 0
        {
            assert!(std::time::Instant::now() < until, "relay slots not reclaimed");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    #[test]
    fn bidi_idle_is_not_socks_idle() {
        for (kind, expected) in [
            (BridgeKind::Bidi, true),
            (BridgeKind::Socks, false),
            (BridgeKind::Desktop, true),
        ] {
            let (a, _aa) = pair();
            let (b, _bb) = pair();
            nonblock(&a).unwrap();
            nonblock(&b).unwrap();
            let mut flow = Flow::new(a, b, kind);
            flow.last = std::time::Instant::now() - std::time::Duration::from_secs(130);
            assert_eq!(flow.pump(), expected);
        }
    }
}
