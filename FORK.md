# Aibility-AI PRoot Next Android fork

This is a downstream port of [selkies-project/proot-next](https://github.com/selkies-project/proot-next) for unrooted Android ARM64 inside the Workbench app. The project stays under the upstream [MPL-2.0 license](LICENSE). Upstream authorship, copyright notices, and history remain intact.

The upstream `main` branch is mirrored without downstream modifications. Our `android` branch follows stable upstream releases; the initial baseline is [0.3.15](https://github.com/selkies-project/proot-next/releases/tag/0.3.15) (`e71330bb8925120b532a85d5ff89a8300583ef47`). GitHub Actions are disabled for this fork. This repository does not publish Workbench APKs.

The port preserves seccomp user notification and the thin ptrace exec tier; it does not use full syscall tracing. Regular Linux builds do not enable Android features. Workbench integration enables `android-workbench`, which includes `android-compat`. Only the Android AArch64 application environment is supported by that integration.

## Maintainer guide

- [Upstream updates](docs/android/UPSTREAM.md)
- [Android architecture and build contract](docs/android/ANDROID.md)
- [Security boundary and limitations](docs/android/SECURITY.md)
- [Tests and verification gates](docs/android/TESTING.md)
- [Downstream change log](docs/android/CHANGELOG.md)

A **qualified experimental** snapshot exists; the cleanup is not itself a release qualification. Follow the test gates before distributing any new native bundle or APK.
