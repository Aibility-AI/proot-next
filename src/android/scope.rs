//! Track the process subtree subject to browser network enforcement.

use super::config::{scope_exe, scoped_mode, strict, workbench_mode};
use crate::sys::Result;
use crate::syscall::notify::Req;

/// Check whether a notification comes from the restricted browser subtree.
///
/// # Arguments
/// * `r` - Tracee notification.
///
/// # Errors
/// Returns `EACCES` if strict scoping is enabled but tracee identity is unavailable.
pub(super) fn scoped(r: &Req) -> Result<bool> {
    if !strict() {
        return Ok(false);
    }
    if !scoped_mode() {
        return Ok(true);
    }
    r.ctx
        .procs
        .named(r.pid as i32)
        .map(|i| i.browser_scoped)
        .ok_or(libc::EACCES)
}
/// Activate the browser scope at exec, rejecting unexpected inherited descriptors.
///
/// # Arguments
/// * `ctx` - Runtime process state.
/// * `pid` - Process stopped at exec before the new image starts.
///
/// # Returns
/// False if the descriptor table cannot be verified or contains a prohibited descriptor.
pub fn exec_scope(ctx: &crate::state::Ctx, pid: i32) -> bool {
    if !strict() {
        return true;
    }
    let Some(path) = scope_exe() else {
        return true;
    };
    let info = ctx.procs.info(pid);
    if info.browser_scoped || info.exe_guest.as_deref() != Some(path) {
        return true;
    }
    // Exec unshares the FD table and removes CLOEXEC descriptors before this
    // stop, and the new image has not executed an instruction.
    ctx.procs.update(pid, |i| i.browser_scoped = true);
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    use std::os::unix::fs::FileTypeExt;
    for entry in fds {
        let Ok(entry) = entry else {
            return false;
        };
        let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            return false;
        };
        let Ok(meta) = std::fs::metadata(entry.path()) else {
            return false;
        };
        let ty = meta.file_type();
        if fd > 2 || !(ty.is_file() || ty.is_fifo() || ty.is_char_device()) {
            eprintln!("WB_NEXT_EGRESS inherited descriptor rejected at scope entry");
            return false;
        }
    }
    if workbench_mode() {
        eprintln!("WORKBENCH_PROOT_BIDI_SCOPE_OK");
        eprintln!("WORKBENCH_PROOT_EGRESS_SCOPE_OK");
    }
    true
}
