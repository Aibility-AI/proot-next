//! Read and validate the private Android runtime configuration.

use std::os::unix::ffi::OsStrExt;
use std::sync::OnceLock;

static PATH: OnceLock<Option<Vec<u8>>> = OnceLock::new();

/// Whether the caller requested Workbench-managed private transport.
pub fn workbench_mode() -> bool {
    std::env::var_os("WB_NEXT_WORKBENCH").as_deref() == Some(std::ffi::OsStr::new("1"))
}
/// Validate the private socket layout before Workbench launch.
///
/// # Returns
/// False when strict scoping or any required path/owner/mode check fails.
pub fn check_configuration() -> bool {
    if !workbench_mode() {
        return true;
    }
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Some(raw) = socket_path() else {
        return false;
    };
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(raw));
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(m) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    let Some(socks) = socks_path() else {
        return false;
    };
    let socks = std::path::Path::new(&socks);
    let Ok(sm) = std::fs::symlink_metadata(socks) else {
        return false;
    };
    let uid = unsafe { libc::geteuid() };
    strict()
        && scoped_mode()
        && raw.len() < 108
        && path.file_name() == Some(std::ffi::OsStr::new("bidi4.sock"))
        && std::fs::canonicalize(parent).ok().as_deref() == Some(parent)
        && m.is_dir()
        && m.uid() == uid
        && m.mode() & 0o777 == 0o700
        && socks.parent() == Some(parent)
        && socks.file_name() == Some(std::ffi::OsStr::new("socks.sock"))
        && sm.file_type().is_socket()
        && sm.uid() == uid
        && sm.mode() & 0o777 == 0o600
}
/// Read the cached path for the private BiDi listener.
pub(super) fn socket_path() -> Option<&'static [u8]> {
    PATH.get_or_init(|| std::env::var_os("WB_NEXT_PRIVATE_BIDI").map(|p| p.as_bytes().to_vec()))
        .as_deref()
}

/// Whether a private BiDi listener path was provided.
pub fn enabled() -> bool {
    socket_path().is_some()
}
/// Whether direct browser network access is prohibited.
pub fn strict() -> bool {
    static STRICT: OnceLock<bool> = OnceLock::new();
    *STRICT.get_or_init(|| std::env::var_os("WB_NEXT_EGRESS").as_deref() == Some(std::ffi::OsStr::new("1")))
}
/// Read the cached guest executable path that enables browser scoping.
pub(super) fn scope_exe() -> Option<&'static [u8]> {
    static SCOPE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    SCOPE
        .get_or_init(|| std::env::var_os("WB_NEXT_SCOPE_EXE").map(|s| s.as_bytes().to_vec()))
        .as_deref()
}
/// Whether enforcement starts when the configured browser executable runs.
pub fn scoped_mode() -> bool {
    scope_exe().is_some()
}

/// Read the configured SOCKS socket path.
pub(super) fn socks_path() -> Option<std::ffi::OsString> {
    std::env::var_os("WB_NEXT_SOCKS_PATH")
}

/// Read the configured desktop X11 socket path.
pub(super) fn x11_path() -> Option<std::ffi::OsString> {
    std::env::var_os("WB_NEXT_X11_PATH")
}

/// Read the configured native broker PID.
pub(super) fn broker_pid() -> Option<std::ffi::OsString> {
    std::env::var_os("WB_NEXT_BROKER_PID")
}

/// Session-scoped port approved by the Android control app. This is read
/// in the supervisor (not a tracee's modifiable environment).
pub(super) fn approved_browser_port() -> Option<u16> {
    static PORT: OnceLock<Option<u16>> = OnceLock::new();
    *PORT.get_or_init(|| {
        if !strict() || !workbench_mode() || !super::transparent_tcp::local_enabled() {
            return None;
        }
        let raw = std::env::var("WB_NEXT_BROWSER_LOCAL_PORT").ok()?;
        let port = raw.parse::<u16>().ok()?;
        (port >= 1024 && raw == port.to_string()).then_some(port)
    })
}
