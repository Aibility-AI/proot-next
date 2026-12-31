//! Android filesystem fallbacks for syscalls denied by the app sandbox.

use crate::fs::canon::fd_path;
use crate::sys::{Result, errno};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Android's inherited app seccomp policy may trap openat2 instead of returning
/// ENOSYS. Walk one validated path component relative to the pinned directory.
/// A no-follow O_PATH descriptor lets us classify the same inode without a
/// second pathname lookup. Explicit mount-crossing restrictions are unsupported
/// here: refuse them rather than approximating with st_dev (bind mounts can have
/// the same device number).
pub(crate) fn open_dir_component(dir: &OwnedFd, comp: &[u8], limits: u64) -> Result<OwnedFd> {
    if limits != 0 {
        return Err(libc::EOPNOTSUPP);
    }
    if comp.is_empty() || comp == b"." || comp == b".." || comp.contains(&b'/') {
        return Err(libc::EINVAL);
    }
    let c = CString::new(comp.to_vec()).map_err(|_| libc::EINVAL)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } < 0 {
        return Err(errno());
    }
    let mode = unsafe { st.assume_init() }.st_mode & libc::S_IFMT;
    if mode == libc::S_IFLNK {
        return Err(libc::ELOOP);
    }
    if mode != libc::S_IFDIR {
        return Err(libc::ENOTDIR);
    }
    Ok(fd)
}

/// Android may trap faccessat2. For the common case use the kernel's ordinary
/// access check through an already-pinned, non-symlink object. Do not
/// approximate symlink no-follow or effective-ID semantics.
pub(crate) fn access_fd(fd: &OwnedFd, mode: i32, effective: bool) -> Result<i64> {
    if effective && unsafe { libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid() } {
        return Err(libc::EOPNOTSUPP);
    }
    if crate::fs::canon::fstat_mode(fd)? & libc::S_IFMT == libc::S_IFLNK {
        return Err(libc::EOPNOTSUPP);
    }
    let path = fd_path(fd);
    crate::sys::check(unsafe { libc::syscall(libc::SYS_faccessat, libc::AT_FDCWD, path.as_ptr(), mode) })
}

/// Seals all mutations and rewinds a memfd before injection into the guest.
///
/// # Arguments
/// * `fd` - A memfd created with MFD_ALLOW_SEALING.
///
/// # Returns
/// True only when the write, growth, shrink and seal locks and the rewind succeed.
pub(crate) fn seal_readonly(fd: RawFd) -> bool {
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) == 0 && libc::lseek(fd, 0, libc::SEEK_SET) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_memfd_is_immutable_and_rewound() {
        let name = c"android-test";
        let fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                name.as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        let bytes = b"guest";
        assert_eq!(
            unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) },
            bytes.len() as isize
        );
        assert!(seal_readonly(fd.as_raw_fd()));
        assert_eq!(unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) }, 0);
        assert_eq!(
            unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), 1) },
            -1
        );
        assert_eq!(errno(), libc::EPERM);
        assert_eq!(unsafe { libc::ftruncate(fd.as_raw_fd(), 0) }, -1);
        assert_eq!(errno(), libc::EPERM);
    }

    #[test]
    fn an_unsealable_descriptor_is_not_accepted() {
        let name = c"android-unsealable";
        let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        assert!(!seal_readonly(fd.as_raw_fd()));
    }
}
