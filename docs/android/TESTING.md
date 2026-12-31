# Test and verification matrix

The release gate must cover the normal upstream build as well as the Android feature build. Historical experimental measurements are references, not a pass for the cleaned revision.

## Linux host

Use a Linux host whose kernel/capabilities permit upstream ptrace and seccomp tests. As described in [AGENTS.md](../../AGENTS.md), build the compat probes and acquire the rootfs before running the end-to-end suite:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --features android-workbench -- -D warnings
cargo test --locked --features android-workbench --lib
tests/probes/build.sh
scripts/fetch-rootfs.sh ghcr.io/linuxserver/proot-apps:debian-trixie rootfs
PROOT_TEST_ROOTFS="$PWD/rootfs" cargo test --locked
PROOT_TEST_ROOTFS="$PWD/rootfs" PROOT_NO_PTRACE=1 cargo test --locked
PROOT_TEST_ROOTFS="$PWD/rootfs" PROOT_GUEST_STUB=force cargo test --locked
pre-commit run --all-files
```

The rootfs helper uses a floating image tag but verifies downloaded layers; record the image version and manifest digest for repeatable comparisons. Report skipped probes and rootfs cases explicitly. Test the ordinary Linux desktop entry point (proot-apps), and Steam webhelper in selkies where bwrap mode was changed, as required by upstream instructions.

Build the native bundle from two clean checkouts at different absolute paths using the pinned toolchain and [build script](ANDROID.md#native-build). Compare all staged files byte for byte (including the two ELF artifacts, build provenance, and checksums). Record the actual checkout paths and digests. A matched build on a single host is evidence of source-path independence; it does not establish cross-host reproducibility.

The Android feature build has Android-specific loader/path restrictions and cannot execute its normal app startup on generic Linux. Run its applicable unit tests there, its cross build via [the native build procedure](ANDROID.md#native-build), and its end-to-end tests in a real ordinary Android application UID. Feature-free Linux tests cannot substitute for Android kernel and SELinux coverage.

Also run Clippy and library tests for `android-compat` alone. Maintain test coverage for unsupported syscalls, pathname traversal, loader byte identity, credential and descriptor scope, relay reservation and cleanup, and failed operation recovery. Add a regression case for each application failure found. If any checks fail because of a restricted host or unavailable tool, record the exact failure and rerun on a capable host rather than dropping the test.

## Disposable Android ARM64 emulator

Install a signature-matched experimental Workbench controller/runtime pair only on a disposable, explicitly selected emulator. Record exact source and APK hashes, toolchain and overlay manifest. Test normal entry points, not merely the native binary:

1. Headless start, stop, restart, traditional PRoot fallback, shell/files/MCP, plug-ins and local Sites.
2. Desktop optional activation, screenshot and native accessibility click/type; Firefox demand activation, tab lifecycle, foreground and background ARIA; test duplicate tabs and stale/replaced references.
3. Private BiDi and SOCKS lifecycle: positive and denied address probes (IPv4, IPv6, UDP), inherited/socket-transfer probes and unrelated UID denial with positive controls; configuration failure, teardown, restart and stale sockets.
4. Actual broker public TLS, DNS mixed/rebinding cases, network changes/recovery and failure; verify Android credential separation, enforcing SELinux and Firefox content-process sandbox status. No externally accessible TCP debug port.
5. Same-size warmed local TCP-forwarding benchmark for each backend (10, 25, 50, 100, 200 concurrent requests); require exact completed-body/forwarded-byte counts, record median and p95 over repeated trials. Do not divide timings from unequal fixtures. Record process count, memory, latency, CPU and context switches on the same workload; quantify failures and cancelled trials.
6. Public browsing, video after advertisements, CC as provided by the player, and sustained playback/caption collection. Network guard remains active throughout. Upstream delivery errors are separate from supervisor compatibility, but do not mark captions passed without real data.
7. Confirm no process leak, zombie buildup, private socket exposure, false acceptance of stale browser identities, or fatal regressions. Include cold-start stability and concurrent workloads near the runtime process budget.

Repeat on a physical device only after explicit approval, using a signed in-place upgrade with previous verified installation available for rollback. Preserve the profile and workspace. Never uninstall or clear data as a shortcut.

## Historical baselines (not results for the cleanup)

| Evidence | Result for experimental v10 |
|---|---|
| Rust unit suite | 97/97 |
| Standalone native guard | Three runs with 133 pass markers each |
| Actual Android desktop/MCP, public browser, native semantic actions | Passed selected workflows; background ARIA intermittent |
| Physical Pixel 6 | Selected workflows passed; peak 27 runtime processes; zero zombies |
| Matched local SOCKS TCP forwarding (three Next repetitions) | 1,155/1,155 measured 2 KiB responses; 200 median 1.795s, p95 1.603s; traditional PRoot lost browser context at 25, so no matched 200-request speedup ratio |
| YouTube playback/captions | Not qualified; direct native Firefox and Chromium also reproduced 60-second buffering window and empty caption response |

The original 200-request direct synthetic fixture returned data without actual forwarding; do not compare its 120ms result to the forwarding workload. A media/player error reproducible outside PRoot is not evidence that a runtime security setting should be changed.

Record actual tests run, results, logs, exact revision, and any remaining gaps in the integration report. No promotion without explicit review and a qualifying artifact.
