# Android ARM64 port

## Design

Upstream architecture is described in [ARCHITECTURE.md](../ARCHITECTURE.md). The Android port retains the single supervisor with a ptrace exec tier and parallel seccomp user-notification workers. It adds platform accommodation for Android's inherited syscall restrictions and Workbench-specific coordination for private browser transport and desktop IPC. The temporary hybrid startup-tracing experiment is not part of the intended maintained backend; historical behavior is preserved in the recovery snapshot.

Feature selection:

| Build | Features | Intended environment |
|---|---|---|
| Upstream Linux | None | Original Linux x86-64 and AArch64 hosts |
| Android platform support | `android-compat` | Compatibility code for Android ARM64 application UIDs |
| Workbench Android runtime | `android-workbench` | Includes `android-compat`, managed Firefox network scope, private BiDi/SOCKS and desktop IPC |

Do not use Linux-only namespace/trampoline modes as evidence of Android support. The port requires ptrace exec handling and compatible seccomp user notifications. Guest `openat2` is rejected rather than silently ignoring requested resolution semantics. Reopening procfs-backed immutable data can use a sealed memfd fallback on Android. Only AArch64 Android APKs are qualified; 32-bit guest execution, alternative architectures and no-ptrace/guest-stub execution are outside the Android contract.

## Native build

Use a clean Linux checkout, Rust/Cargo 1.97.1 (the toolchain observed on the experimental builder), and `aarch64-unknown-linux-musl`. The repository's Cargo config selects static linking via rust-lld; this is a **static Linux ARM64 executable** embedded in an Android APK, not a dynamically linked Android NDK executable.

```sh
rustup toolchain install 1.97.1 --profile minimal
rustup target add --toolchain 1.97.1 aarch64-unknown-linux-musl
RUSTUP_TOOLCHAIN=1.97.1 scripts/build-android.sh /tmp/proot-next-android-build
```

The output directory must not exist. The script builds the `proot` binary from the locked Cargo dependency graph and stages:

- `libprootnext.so` (static executable)
- `libprootnext-loader.so` (the role-specific copy of the committed AArch64 exec shim)
- `BUILD-INFO.txt` (exact source commit, input hashes, compiler, target and features)
- `SHA256SUMS` (output verification)
- `LICENSE`

Verify with `(cd /tmp/proot-next-android-build && sha256sum -c SHA256SUMS)`. Both executable files must be ELF AArch64, without a program interpreter. The loader is derived from the checked-in `src/exec/shim/bin/shim-aarch64`: the single role marker ending in `e` changes to `l`, exactly as upstream `loader_bytes` does, rather than building a separately drifting loader. Runtime checks its bytes against the embedded loader and requires an APK native-library directory under `/data/app`. Android does not execute a copy in writable application storage.

The script records the intended inputs. The release profile retains debug information, but the build remaps the source checkout directory to `/usr/src/proot-next` to remove checkout-path dependence from the native executable and its provenance. Use the same pinned toolchain and locked dependency sources; a matching build on one Linux host is not proof of identical output across all build hosts. Record actual build paths in verification evidence rather than embedding them in the staged bundle. The v10 binary and source archive are historical evidence, not the expected hashes of a cleaned build.

## Workbench runtime contract

Maintain the launch variables and readiness markers together with Workbench. They are supervisor configuration, not a public browser protocol:

| Variable | Role |
|---|---|
| `WB_NEXT_WORKBENCH=1` | Activate the Workbench-specific launch validation and IPC handling. |
| `WB_NEXT_PRIVATE_BIDI` | Host pathname for the private `bidi4.sock` endpoint. |
| `WB_NEXT_EGRESS=1` | Enable strict managed-browser egress handling. |
| `WB_NEXT_SCOPE_EXE` | Exact nominal guest executable to which browser scope attaches at exec. |
| `WB_NEXT_SOCKS_PATH` | Existing host `socks.sock` endpoint in the same private generation directory. |
| `WB_NEXT_BROKER_PID` | Expected broker PID, supplied by the runtime for peer verification. |
| `WB_NEXT_X11_PATH` | Host X11 socket used by the allowed private desktop bridge. |

In Workbench mode the generation directory must be canonical, owned by the runtime UID, mode 0700; named SOCKS socket must be a Unix socket of the same owner and mode 0600. Browser scope is inherited after exec and new descendants are tracked. Launch and startup must fail closed if required private-transport configuration or enforcement cannot be established. Do not rename or remove consumed `WORKBENCH_PROOT_*` protocol markers without coordinated changes to the packaging runtime.

The managed browser connects to the guest pathname `/run/workbench/bidi/socks.sock`; browser-control listening is exposed only as a private filesystem socket. Browser-bound socket operations are intercepted and pinned. A byte-only bridge limits external descriptor transfer; narrowly scoped X11 and D-Bus paths use checked peer identities. The relay runs one worker thread, with separate flow reservations for 64 SOCKS, four BiDi and 16 desktop connections. It is not a public TCP listener. See [SECURITY.md](SECURITY.md) for scope.

## Debian overlays belong to Workbench

Do not commit patched glibc, libnuma, libuv or generated compatibility libraries to this Rust fork. They are separate, source-built package overlays:

| Debian source package | Qualified experimental version | Compatibility purpose |
|---|---|---|
| glibc | `2.41-12+deb13u6` | Robust-list/rseq userspace compatibility; use accept4 instead of denied raw accept; permit an unchanged setuid/setgid only when current real/effective/saved IDs all match; legacy faccessat fallback. |
| numactl (libnuma) | `2.0.19-1` | get_mempolicy compatibility. |
| libuv1 | `1.50.0-2` | Disable io_uring epoll batching and SQPOLL; use the ordinary epoll fallback for stock Node.js. |

Workbench owns the per-file original/overlay SHA-256 manifest, patch series and build commands, package source archives, notices and activation lifecycle. Rebind only exact checked versions: no editing installed Debian package files, no loose version-based fallback and no silent use of unknown overlay binaries. Version mismatch must fail closed or use the explicitly chosen traditional PRoot backend. Process-shared robust mutex recovery, fresh-install and feature-install overlay activation, and automatic Debian upgrade qualification remain open.

Historical v10 overlay examples (not a permanent pin for future builds):

| File | Original SHA-256 | Overlay SHA-256 |
|---|---|---|
| libc.so.6 | `fc40e38df5df54fccfaa4fc3040dba6e299721a3d3e7b1024da8ae0ccd584170` | `68cb9c3fdb49a8230777630afb2bcd6aadb03508ca72343ac4966d7a29452d63` |
| libnuma.so.1.0.0 | `f6217deffe1a335dccd6c339e620b76d022921a231e157a0fbeb69f0927003a4` | `7a28aaa2890ebe4e9d88ef381e0b37626d16d83a7c225e7355d56407da06caab` |
| libuv.so.1.0.0 | `73a4d9da03c0b92587d41f080f0ba5594597b3e8471f8784cdb6924e58afa6af` | `c0a9a8951540456ebdf0c524a8961ffad90422fbc7ac96a8d3736b9037dbac6f` |

The authoritative historical manifest includes the other glibc objects as well. The corresponding-source archive from the v10 experiment has SHA-256 `ef3a50edff93b61575d586421295541bc7d682295cde5f873c22bf5cab7dbf08`; its source-integration-v10 archive has SHA-256 `6d2879a011c7ff3f88951c1420ff230e23784d1c0d18fd3b615c89eadaded338`. Archive source and build recipes must travel with any distributed modified covered components as their licenses require. Keep upstream MPL notices and source availability for this fork.

Workbench owns Xvnc/Openbox/Tint2, Xauthority cookie creation, codecs, broker lifecycle, browser preferences, MCP and ARIA. These do not belong in this fork. For example, disabling X11 MIT-SHM avoids an unsupported Android SysV shared-memory call; that is a desktop activation decision, not a new syscall emulation.
