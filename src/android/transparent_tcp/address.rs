//! Virtual IPv4 and loopback-only IPv6 addresses and guest sockaddr marshalling.

use crate::sys::Result;
use crate::syscall::notify::Req;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Address {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}
pub(super) const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub(super) const MAPPED_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1];
impl Address {
    pub(super) fn family(self) -> i32 {
        match self {
            Self::V4(..) => libc::AF_INET,
            Self::V6(..) => libc::AF_INET6,
        }
    }
    pub(super) fn port(self) -> u16 {
        match self {
            Self::V4(_, p) | Self::V6(_, p) => p,
        }
    }
    pub(super) fn with_port(self, p: u16) -> Self {
        match self {
            Self::V4(ip, _) => Self::V4(ip, p),
            Self::V6(ip, _) => Self::V6(ip, p),
        }
    }
    pub(super) fn wildcard(family: i32, p: u16) -> Self {
        if family == libc::AF_INET6 {
            Self::V6([0; 16], p)
        } else {
            Self::V4([0; 4], p)
        }
    }
    pub(super) fn from_ipv4_bytes(a: [u8; 6]) -> Self {
        Self::V4(a[..4].try_into().unwrap(), u16::from_be_bytes([a[4], a[5]]))
    }
    pub(super) fn is_v4_loopback(self) -> bool {
        matches!(self,Self::V4(ip,_) if ip==LOOPBACK) | matches!(self,Self::V6(ip,_) if ip==MAPPED_LOOPBACK)
    }
    pub(super) fn is_loopback(self) -> bool {
        self.is_v4_loopback() || matches!(self,Self::V6(ip,_) if ip==LOOPBACK6)
    }
    pub(super) fn bindable(self) -> bool {
        match self {
            Self::V4(ip, _) => ip == LOOPBACK || ip == [0; 4],
            Self::V6(ip, _) => ip == LOOPBACK6 || ip == [0; 16],
        }
    }
    pub(super) fn loopback_as(self, family: i32, p: u16) -> Self {
        if family == libc::AF_INET {
            Self::V4(LOOPBACK, p)
        } else if self.is_v4_loopback() {
            Self::V6(MAPPED_LOOPBACK, p)
        } else {
            Self::V6(LOOPBACK6, p)
        }
    }
    pub(super) fn accepts(self, dest: Self, v6_only: bool) -> bool {
        match self {
            Self::V4(..) => dest.is_v4_loopback(),
            Self::V6(ip, _) => {
                if dest.is_v4_loopback() {
                    ip == [0; 16] && !v6_only
                } else {
                    dest.is_loopback() && (ip == [0; 16] || ip == LOOPBACK6)
                }
            }
        }
    }
}

pub(super) const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

pub(super) fn read_address(r: &Req, family: i32) -> Result<Address> {
    let size = if family == libc::AF_INET6 { 28 } else { 16 };
    if r.arg(2) != size {
        return Err(libc::EINVAL);
    }
    let a = r.read(r.arg(1), size as usize)?;
    if a[..2] != (family as u16).to_ne_bytes() {
        return Err(libc::EAFNOSUPPORT);
    }
    let p = u16::from_be_bytes([a[2], a[3]]);
    if family == libc::AF_INET6 {
        if a[4..8] != [0; 4] || a[24..28] != [0; 4] {
            return Err(libc::EINVAL);
        }
        Ok(Address::V6(a[8..24].try_into().unwrap(), p))
    } else {
        Ok(Address::V4(a[4..8].try_into().unwrap(), p))
    }
}

pub(super) fn write_address(r: &Req, addr: Address) -> Result<()> {
    let mut raw = [0u8; 28];
    raw[..2].copy_from_slice(&(addr.family() as u16).to_ne_bytes());
    raw[2..4].copy_from_slice(&addr.port().to_be_bytes());
    let len = match addr {
        Address::V4(ip, _) => {
            raw[4..8].copy_from_slice(&ip);
            16
        }
        Address::V6(ip, _) => {
            raw[8..24].copy_from_slice(&ip);
            28
        }
    };
    let room = u32::from_ne_bytes(r.read(r.arg(2), 4)?.try_into().map_err(|_| libc::EFAULT)?) as usize;
    r.valid()?;
    r.write(r.arg(1), &raw[..room.min(len)])?;
    r.write(r.arg(2), &(len as u32).to_ne_bytes())?;
    Ok(())
}
