//! Authenticate explicit self credentials on managed Android desktop IPC.

use crate::sys::Result;

/// Linux checks SCM_CREDENTIALS against the kernel's actual credentials.
/// Workbench's nominal Android guest uid/gid are not kernel identities; map
/// only honest self credentials to the actual app UID/GID. Keep the tracee
/// itself issuing sendmsg, so the kernel still authenticates the sender PID
/// and all recipients see real credentials outside the virtual guest.
///
/// # Arguments
/// * `ctx` - Shared supervisor state.
/// * `regs` - Registers of the stopped tracee.
///
/// # Errors
/// Rejects an unsupported ABI, unreadable buffers or oversized rewritten control data.
pub(crate) fn rewrite_self_credentials(
    ctx: &crate::state::Ctx,
    regs: &mut crate::tracee::regs::Regs,
) -> Result<()> {
    if regs.abi() != crate::abi::Abi::Aarch64 {
        return Err(libc::EOPNOTSUPP);
    }
    let pid = regs.pid() as u32;
    let view = ctx.view(pid as i32);
    if !view.fake_root {
        return Ok(());
    }
    let mut msg = [0u8; 56];
    ctx.mem.read(pid, regs.arg(1), &mut msg)?;
    let ptr = u64::from_ne_bytes(msg[32..40].try_into().unwrap());
    let len = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
    if ptr == 0 || len < 16 {
        return Ok(());
    }
    if len > 65536 {
        return Err(libc::E2BIG);
    }
    let mut control = vec![0u8; len];
    ctx.mem.read(pid, ptr, &mut control)?;
    let mut pos = 0usize;
    let mut changed = false;
    let ids = ctx.ids_in(&ctx.procs.info(pid as i32));
    while pos + 16 <= len {
        let size = u64::from_ne_bytes(control[pos..pos + 8].try_into().unwrap()) as usize;
        if size < 16 || size > len - pos {
            return Ok(());
        }
        let level = i32::from_ne_bytes(control[pos + 8..pos + 12].try_into().unwrap());
        let kind = i32::from_ne_bytes(control[pos + 12..pos + 16].try_into().unwrap());
        if level == libc::SOL_SOCKET && kind == libc::SCM_CREDENTIALS && size == 28 {
            let sender = i32::from_ne_bytes(control[pos + 16..pos + 20].try_into().unwrap());
            let uid = u32::from_ne_bytes(control[pos + 20..pos + 24].try_into().unwrap());
            let gid = u32::from_ne_bytes(control[pos + 24..pos + 28].try_into().unwrap());
            if sender == ctx.tgid(pid as i32)
                && [ids.ruid, ids.euid, ids.suid].contains(&uid)
                && [ids.rgid, ids.egid, ids.sgid].contains(&gid)
            {
                control[pos + 20..pos + 24].copy_from_slice(&unsafe { libc::getuid() }.to_ne_bytes());
                control[pos + 24..pos + 28].copy_from_slice(&unsafe { libc::getgid() }.to_ne_bytes());
                changed = true;
            }
        }
        pos += (size + 7) & !7;
    }
    if changed {
        if len > 4096 {
            return Err(libc::E2BIG);
        }
        let slot = regs.alloc_stack(len as u64);
        ctx.mem.write(pid, slot, &control)?;
        msg[32..40].copy_from_slice(&slot.to_ne_bytes());
        let header = regs.alloc_stack(msg.len() as u64);
        ctx.mem.write(pid, header, &msg)?;
        regs.set_arg(1, header);
    }
    Ok(())
}
