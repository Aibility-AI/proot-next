# Downstream change log

## Unreleased — maintainability cleanup

Baseline: upstream 0.3.15, commit `e71330bb8925120b532a85d5ff89a8300583ef47`.

- Separate Android platform compatibility and Workbench integration features from ordinary Linux builds.
- Keep Android-specific module responsibilities focused on platform/loader compatibility, private transports, process scope, credentials and desktop IPC. Retire temporary hybrid startup tracing from the maintained path without weakening application filters.
- Document upstream update policy, native artifact generation, security limits and qualification gates. Keep Debian overlay package sources and build recipes in Workbench.
- Preserve the previous experiment as a local recovery tag. Do not treat the cleanup as a production release until the new binary is qualified again.

## Experimental snapshot v10 — 2026-12-31

Commit `50f2f7ab3466b680f5eb352e70b264a71605ea6a` captures the integrated experimental source. Tested with source-built Debian overlays, private BiDi and SOCKS5, desktop IPC/credential fixes, and stock Firefox ESR.

Selected Android emulator and physical Pixel workflows passed. Unit tests and repeated native guard probes passed. Background ARIA, whole-runtime network isolation, process-shared robust mutex recovery, fresh-install overlay lifecycle and formal release qualification remain open. The deterministic YouTube media/caption failure also occurs in direct native browsers and remains unqualified.

Historical identifiers:
- Native executable SHA-256: `f0dd0bc82901deb64e1352ba9405acea18c76289640451ae1098d8c47b265531`.
- Loader SHA-256: `5d34ad0ac56967b66cd97725edab7057122d4f5eb64b1a0595ea9f96a75fd1d6`.
- Native source archive SHA-256: `6d2879a011c7ff3f88951c1420ff230e23784d1c0d18fd3b615c89eadaded338`.
- Combined corresponding-source archive SHA-256: `ef3a50edff93b61575d586421295541bc7d682295cde5f873c22bf5cab7dbf08`.

These hashes identify historical evidence only; no claim that a cleanup build must have those hashes.
