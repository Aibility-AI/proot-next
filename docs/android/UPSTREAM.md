# Upstream updates

## Branch policy

- `main`: unmodified upstream mirror; fast-forward only.
- `android`: downstream port maintained on a reviewed stable upstream baseline.
- Local experiment or cleanup branches: no release significance until reviewed and tested.
- Preserve local recovery tags around risky changes. Do not rewrite a shared downstream branch; for a new patch series, use a new branch before publishing it.

Configure `origin` to the Aibility-AI fork and `upstream` to the source project. Disable pushes to upstream:

```sh
git remote -v
git remote set-url --push upstream DISABLED
git fetch --prune upstream
git fetch --prune origin
```

If setting up a fresh clone, add the upstream fetch remote first:

```sh
git remote add upstream https://github.com/selkies-project/proot-next.git
```

Check the fork's Actions settings before the first push. The upstream workflows publish on `main` pushes and release tags; **keep GitHub Actions disabled on the fork**. A repository administrator with the GitHub CLI can verify:

```sh
gh api repos/Aibility-AI/proot-next/actions/permissions
```

The response must contain `"enabled":false`. If it does not, stop and ask the repository administrator to disable Actions; do not push while automatic publication is enabled. Inherited workflow files remain unchanged so the upstream mirror stays clean.

## Synchronize the mirror

Only with a clean checkout:

```sh
git switch main
git merge --ff-only upstream/main
git push origin main
```

A mirror conflict or local divergence is a reason to stop, not to force-push. Never merge the Android branch into `main`.

## Integrate a new stable version

1. Review upstream change notes and relevant architecture changes. Fetch the selected stable tag and record its full commit hash; verify it is in upstream history. Do not implicitly switch to a floating development branch.
2. On a clean current `android`, create a separate integration branch. Record the previous Android commit for rollback. Merge the selected **full upstream commit hash**, resolve conflicts and preserve defaults without Android features.
3. Review changes in syscall mapping, BPF filters, notification delivery, descriptor transfers, ELF/trampoline roles, path resolution and process lifecycle. Do not mechanically choose either side of a security conflict.
4. Run [the full verification matrix](TESTING.md), including native Linux, ordinary Android app UID, and integrated Workbench regressions. Record new source, lockfile, toolchain, native artifact and shim hashes. If Debian overlays changed, qualify them in Workbench independently.
5. Review the integration diff before fast-forwarding the Android branch to the tested integration result. Push the Android branch normally only after approval for publication. Keep the previous tested commit available.

The Workbench packaging repository owns APK versioning, signing, component cache fingerprints, overlay sources and corresponding-source archives. A successful fork build alone is not a Workbench release.

Initial experimental recovery point: `50f2f7ab3466b680f5eb352e70b264a71605ea6a` (Android integration v10 on 0.3.15). A local tag named `android-experimental-v10-20261231` preserves this snapshot. It is not an upstream release tag and need not be published.
