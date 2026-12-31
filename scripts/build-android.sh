#!/usr/bin/env bash
# Build the static ARM64 executable and its matching APK loader.
set -euo pipefail
export LC_ALL=C

usage() {
    printf 'Usage: %s NEW_OUTPUT_DIRECTORY\n' "${0##*/}"
}
if [[ ${1:-} = --help || ${1:-} = -h ]]; then
    usage
    exit 0
fi
if [[ $# -ne 1 ]]; then
    usage >&2
    exit 2
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
out="$1"
if [[ "$out" != /* ]]; then out="$PWD/$out"; fi
if [[ -e "$out" || -L "$out" ]]; then
    printf 'Output directory already exists: %s\n' "$out" >&2
    exit 1
fi
cd "$root"

if [[ -n "$(git status --porcelain --untracked-files=normal)" ]]; then
    printf 'Use a clean, committed source checkout.\n' >&2
    exit 1
fi
if [[ "$(rustc --version)" != 'rustc 1.97.1 '* ]]; then
    printf 'Select the pinned Rust toolchain 1.97.1 (see docs/android/ANDROID.md).\n' >&2
    exit 1
fi
if [[ -n "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}${RUSTC:-}${RUSTC_WRAPPER:-}${RUSTC_WORKSPACE_WRAPPER:-}" ||
      -n "${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS:-}${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-}" ]]; then
    printf 'Unset custom Rust flags and compiler wrappers before building.\n' >&2
    exit 1
fi

target=aarch64-unknown-linux-musl
features=android-workbench
source_prefix=/usr/src/proot-next
# Remap checkout paths without replacing the target linker flags in .cargo/config.toml.
# Cargo merges the additional array entry with the existing target rustflags.
remap=$(python3 -c 'import json, sys; print(json.dumps([sys.argv[1]], ensure_ascii=False))' \
    "--remap-path-prefix=$root=$source_prefix")
cargo --config "target.$target.rustflags=$remap" build --locked --release \
    --no-default-features --features "$features" \
    --target "$target" --target-dir "$root/target" --bin proot

mkdir -p "$(dirname "$out")"
stage=$(mktemp -d "${out}.tmp.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
install -m 0755 "$root/target/$target/release/proot" "$stage/libprootnext.so"
python3 - "$root/src/exec/shim/bin/shim-aarch64" "$stage/libprootnext-loader.so" <<'PY'
import pathlib
import sys

shim = pathlib.Path(sys.argv[1]).read_bytes()
marker = b"\0proot-next shim role: e"
if shim.count(marker) != 1:
    raise SystemExit("Expected exactly one embedded exec-shim role marker")
offset = shim.index(marker) + len(marker) - 1
loader = shim[:offset] + b"l" + shim[offset + 1 :]
pathlib.Path(sys.argv[2]).write_bytes(loader)
PY
chmod 0755 "$stage/libprootnext-loader.so"

for artifact in "$stage/libprootnext.so" "$stage/libprootnext-loader.so"; do
    header=$(readelf -h "$artifact")
    segments=$(readelf -l "$artifact")
    if ! grep -Eq 'Class:[[:space:]]+ELF64' <<< "$header" ||
        ! grep -Eq 'Machine:[[:space:]]+AArch64' <<< "$header" ||
        grep -Eq '^[[:space:]]*INTERP[[:space:]]' <<< "$segments"; then
        printf 'Expected a static AArch64 ELF64 executable: %s\n' "$artifact" >&2
        exit 1
    fi
done

cp "$root/LICENSE" "$stage/LICENSE"
{
    printf 'commit=%s\ntarget=%s\nfeatures=%s\nsource_prefix=%s\n' \
        "$(git rev-parse HEAD)" "$target" "$features" "$source_prefix"
    rustc -Vv
    cargo -V
    sha256sum Cargo.lock .cargo/config.toml src/exec/shim/bin/shim-aarch64
} > "$stage/BUILD-INFO.txt"
(
    cd "$stage"
    sha256sum libprootnext.so libprootnext-loader.so LICENSE BUILD-INFO.txt > SHA256SUMS
    sha256sum -c SHA256SUMS
)
if [[ -e "$out" || -L "$out" ]]; then
    printf 'Output directory appeared during build: %s\n' "$out" >&2
    exit 1
fi
mv -T "$stage" "$out"
trap - EXIT
printf 'Android native bundle: %s\n' "$out"
