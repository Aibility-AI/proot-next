# Security boundary and limitations

This is an experimental application-compatible process supervisor, not a general hardened sandbox for native code running under the same Android UID. A clean build passing tests is not security certification. The operating-system boundary remains Android's application UID separation, package identity and enforcing SELinux. The normal Firefox content sandbox must remain enabled.

## Intended guarantees

- Strict browser scope attaches at the configured guest executable and propagates to descendants. Browser startup requires approved configuration; unexpected or inherited nonstandard descriptors are refused at the scope boundary.
- Browser-created networking is restricted to designated private transport. The SOCKS broker's destination policy runs in Workbench; the supervisor denies direct browser network operations, blocks bypass paths, and passes only permitted private Unix peers. BiDi has no public TCP listener. The native broker identifies an expected peer and authorizes destinations before forwarding.
- Private sockets are owned by the runtime UID, mode 0600, in the canonical generation directory of mode 0700. Do not make them broadly accessible.
- Descriptor pinning and byte-only relays prevent external descriptor-bearing messages from crossing those bridges. Private desktop IPC is restricted to the expected tracked X server or D-Bus peer. Correct virtual same-UID credentials only within that narrow contract; leave unrelated Android UID credentials alone.
- Original Debian package files are not modified and overlays are activated only after exact hashes are verified.

## Deliberate limitations

- The browser scope is not whole-runtime network isolation. Unscoped workspace processes retain their normal network behavior. Android UID isolation does not make code executing in the same UID mutually distrustful.
- The runtime's transport policy is separate from private socket permissions. A socket being non-public does not prove all destinations are safely restricted. Verify denial and positive controls after changes to either.
- A byte-only bridge is not a universal substitute for descriptor-carrying desktop IPC. Do not broaden allowed peers or credential rewriting to make an application work.
- The D-Bus association registry is bounded at 4096 records; long-lived saturation, concurrent descriptor transfer, adversarial memory mutation and PID reuse require further stress. The same-UID limitation remains even after passing probe suites.
- No process-shared robust mutex recovery guarantee, no 32-bit Android guarantee, no privilege/root requirement.
- Full Android network isolation, background/duplicate browser-tab accessibility parity and every upstream desktop application are not qualified.

## Regression conditions

Test regular and blocked destinations, direct TCP/UDP attempts, inherited and transferred descriptors, independent unrelated app UID, public listener census, private generation permissions, stale and unrelated peers, broker failure/network change, and supervisor exit. Verify SELinux remains enforcing, the APK runtime is nondebuggable and Firefox's content-process sandbox/filter state is retained. Preserve positive controls; a denial alone proves little.

Never weaken SELinux, the Android application boundary or Firefox's sandbox to reach a performance target. Unknown configuration and unsupported operations must fail closed. Do not record signed media URLs, cookies, authentication tokens or private browser profile data in diagnostics.

## License and disclosure

Upstream MPL-2.0 remains in force. Keep the source of modified covered files available with any distributed executable as required by that license; retain required notices. Workbench owns corresponding source and notices for its separately licensed Debian overlays. Security reports should include a minimal sanitized reproduction and verified affected versions, not credentials or private user data. Coordinate disclosure with the relevant maintainers before public release of sensitive findings.
