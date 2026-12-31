//! Android executes the immutable packaged loader instead of a writable copy.

use std::io;
use std::path::Path;

/// Installs and checks the loader shipped next to the running APK-native executable.
///
/// # Arguments
/// * `dir` - Private launch alias directory.
/// * `expected` - The embedded shim bytes with the loader role marker.
///
/// # Errors
/// A missing or nonmatching loader, an executable outside the APK native directory,
/// a failed symlink, or a failed loader self-check.
pub(crate) fn install(dir: &Path, expected: &[u8]) -> io::Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let native_dir = exe
        .parent()
        .ok_or_else(|| io::Error::other("missing native directory"))?;
    if !native_dir.starts_with("/data/app") {
        return Err(io::Error::other(
            "Android loader must be installed inside the APK native directory",
        ));
    }
    let loader = native_dir.join("libprootnext-loader.so");
    if std::fs::read(&loader)? != expected {
        return Err(io::Error::other(
            "packaged loader bytes do not match embedded loader",
        ));
    }
    let link = dir.join(crate::guest_stub::layout::LOADER_NAME);
    std::os::unix::fs::symlink(&loader, &link)?;
    let out = std::process::Command::new(&link)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .output()?;
    if out.status.code() != Some(126) {
        return Err(io::Error::other(format!("packaged loader did not run: {out:?}")));
    }
    Ok(())
}
