//! Controller-owned SOCKS5 CONNECT and virtual resolver handshakes.

use super::dns_enabled;
use crate::android::config::{broker_pid, socks_path};
use crate::android::socket::{new_stream, peer, unix_address};
use crate::sys::{self, Result};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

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

#[derive(Clone, Copy)]
enum Phase {
    WriteHello,
    ReadHello,
    WriteRequest,
    ReadReply,
}

pub(super) struct Handshake {
    pub(super) stream: OwnedFd,
    phase: Phase,
    offset: usize,
    pub(super) request: [u8; 10],
    response: [u8; 10],
    deadline: Instant,
}

pub(super) fn socks_error(code: u8) -> i32 {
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
    #[cfg(test)]
    pub(super) fn fixture(stream: OwnedFd) -> Self {
        Self {
            stream,
            phase: Phase::WriteHello,
            offset: 0,
            request: [5, 1, 0, 1, 1, 1, 1, 1, 0, 80],
            response: [0; 10],
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }

    pub(super) fn start(destination: [u8; 6]) -> Result<Self> {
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
    pub(super) fn poll_fd(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: match self.phase {
                Phase::WriteHello | Phase::WriteRequest => libc::POLLOUT,
                _ => libc::POLLIN,
            },
            revents: 0,
        }
    }
    pub(super) fn step(&mut self) -> Result<bool> {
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
