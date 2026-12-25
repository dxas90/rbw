#!/usr/bin/env bash
# Package a release build of TARGET as rbw_VERSION_OS_ARCH.tar.gz (binaries,
# license, README and shell completions), reproducibly (SOURCE_DATE_EPOCH).
#
#   tools/package-release.sh TARGET

set -euo pipefail

target="${1:?usage: package-release.sh TARGET}"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)"

case "$target" in
  x86_64-unknown-linux-gnu)   chezmoi_os=linux;  chezmoi_arch=amd64 ;;
  aarch64-unknown-linux-gnu)  chezmoi_os=linux;  chezmoi_arch=arm64 ;;
  x86_64-apple-darwin)        chezmoi_os=darwin; chezmoi_arch=amd64 ;;
  aarch64-apple-darwin)       chezmoi_os=darwin; chezmoi_arch=arm64 ;;
  x86_64-pc-windows-msvc)     chezmoi_os=windows; chezmoi_arch=amd64 ;;
  aarch64-pc-windows-msvc)    chezmoi_os=windows; chezmoi_arch=arm64 ;;
  *) echo "Unknown target: $target" >&2; exit 1 ;;
esac

pkg="rbw_${version}_${chezmoi_os}_${chezmoi_arch}"
bin="target/${target}/release/rbw"

mkdir "$pkg"
cp "$bin" \
  "target/${target}/release/rbw-agent" \
  LICENSE README.md "$pkg/"

if [[ "$target" == "aarch64-linux-android" ]]
then
  # The android binary can't run on the x86_64 runner: run it through
  # qemu-user with a real bionic runtime (see the release workflow).
  run_bin() {
    local qemu
    qemu="$(command -v qemu-aarch64-static || command -v qemu-aarch64)"
    "$qemu" -L "$PWD/android-bionic-sysroot" "$bin" "$@"
  }
elif [[ "$target" == "aarch64-unknown-linux-gnu" ]]
then
  # Shell completions are arch-independent; use the native host binary built
  # alongside the cross binary so we don't need QEMU or a full arm64 sysroot.
  run_bin() { "target/release/rbw" "$@"; }
else
  run_bin() { "./$bin" "$@"; }
fi

mkdir -p "$pkg/completions/bash" "$pkg/completions/zsh" "$pkg/completions/fish"
run_bin completions bash > "$pkg/completions/bash/rbw"
run_bin completions zsh > "$pkg/completions/zsh/_rbw"
run_bin completions fish > "$pkg/completions/fish/rbw.fish"

if command -v gtar >/dev/null 2>&1
then
  tar_bin=gtar
else
  tar_bin=tar
fi
"$tar_bin" --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
  --owner=0 --group=0 --numeric-owner \
  --transform "s,^$pkg/,," \
  -cf - "$pkg" |
  gzip -n -9 > "$pkg.tar.gz"
gzip -t "$pkg.tar.gz"
"$tar_bin" -tzf "$pkg.tar.gz" > "$pkg.contents"
grep -Fqx "rbw" "$pkg.contents"
grep -Fqx "rbw-agent" "$pkg.contents"

# vim: set ft=sh et ts=2 sw=2 :
