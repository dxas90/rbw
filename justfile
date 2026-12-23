# `just` is the entry point for development tasks.  Builds and tests that
# compile Rust run on a remote build host (see AGENTS.md).

set shell := ["bash", "-euo", "pipefail", "-c"]

export RUST_BACKTRACE := "1"
export CARGO_TERM_COLOR := "always"

default-target := "x86_64-unknown-linux-musl"
native-target := "x86_64-unknown-linux-gnu"
default-host := "build-host"
remote-build-base := "~/build/rbw"
remote-cargo-tools := "nixpkgs#cargo nixpkgs#rustc nixpkgs#clippy nixpkgs#pkg-config nixpkgs#openssl nixpkgs#gcc"

# The optional `fido2` feature links libudev; `nix shell` doesn't set up
# PKG_CONFIG_PATH, so point it at systemd's dev output by hand.
# (Escaped so the substitution runs on the remote host, not locally.)
remote-cargo-env := 'PKG_CONFIG_PATH=\$(nix build --no-link --print-out-paths nixpkgs#systemd.dev)/lib/pkgconfig'

# libudev isn't available for musl, so musl builds stick to the default
# features (no `fido2`), like CI does.
musl-features := "--no-default-features --features clipboard"

# Running just without arguments lists the available recipes.
[private]
default:
    @just -l

# Build rbw and rbw-agent remotely, then fetch both binaries locally.
build target=default-target host=default-host:
    #!/usr/bin/env bash
    set -euo pipefail
    host="{{ host }}"
    target="{{ target }}"
    remote_dir="$(ssh -- "$host" "mkdir -p {{ remote-build-base }} && mktemp -d {{ remote-build-base }}/rbw.XXXXXX")"
    cleanup() {
      ssh -- "$host" rm -rf -- "$remote_dir"
    }
    trap cleanup EXIT
    just _sync "$host" "$remote_dir"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c cargo build --locked --all-targets {{ if target =~ "musl" { musl-features } else { "--all-features" } }} --target '$target'"
    just _fetch "$target" "$host" debug "$remote_dir"

# Build release binaries remotely, then fetch both binaries locally.
release target=default-target host=default-host:
    #!/usr/bin/env bash
    set -euo pipefail
    host="{{ host }}"
    target="{{ target }}"
    remote_dir="$(ssh -- "$host" "mkdir -p {{ remote-build-base }} && mktemp -d {{ remote-build-base }}/rbw.XXXXXX")"
    cleanup() {
      ssh -- "$host" rm -rf -- "$remote_dir"
    }
    trap cleanup EXIT
    just _sync "$host" "$remote_dir"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c cargo build --locked --all-targets {{ if target =~ "musl" { musl-features } else { "--all-features" } }} --release --target '$target'"
    just _fetch "$target" "$host" release "$remote_dir"

# Explicit local equivalents for hosts where compiling locally is appropriate.
build-local target=default-target:
    cargo build --locked --all-targets {{ if target =~ "musl" { musl-features } else { "--all-features" } }} --target "{{ target }}"

release-local target=default-target:
    cargo build --locked --all-targets {{ if target =~ "musl" { musl-features } else { "--all-features" } }} --release --target "{{ target }}"

# Run the test suite on the remote build host.
test target=native-target host=default-host:
    #!/usr/bin/env bash
    set -euo pipefail
    host="{{ host }}"
    target="{{ target }}"
    remote_dir="$(ssh -- "$host" "mkdir -p {{ remote-build-base }} && mktemp -d {{ remote-build-base }}/rbw.XXXXXX")"
    cleanup() {
      ssh -- "$host" rm -rf -- "$remote_dir"
    }
    trap cleanup EXIT
    just _sync "$host" "$remote_dir"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c cargo test --locked --all-features --target '$target'"

# Run cargo check on the remote build host.
cargo-check target=native-target host=default-host:
    #!/usr/bin/env bash
    set -euo pipefail
    host="{{ host }}"
    target="{{ target }}"
    remote_dir="$(ssh -- "$host" "mkdir -p {{ remote-build-base }} && mktemp -d {{ remote-build-base }}/rbw.XXXXXX")"
    cleanup() {
      ssh -- "$host" rm -rf -- "$remote_dir"
    }
    trap cleanup EXIT
    just _sync "$host" "$remote_dir"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c cargo check --locked --all-targets --all-features --target '$target'"

# Run clippy with warnings promoted to errors on the remote build host.
clippy target=native-target host=default-host:
    #!/usr/bin/env bash
    set -euo pipefail
    host="{{ host }}"
    target="{{ target }}"
    remote_dir="$(ssh -- "$host" "mkdir -p {{ remote-build-base }} && mktemp -d {{ remote-build-base }}/rbw.XXXXXX")"
    cleanup() {
      ssh -- "$host" rm -rf -- "$remote_dir"
    }
    trap cleanup EXIT
    just _sync "$host" "$remote_dir"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c cargo clippy --locked --all-targets --all-features --target '$target' -- -Dwarnings"

# Build documentation and run doctests on the remote build host.
doc target=native-target host=default-host:
    #!/usr/bin/env bash
    set -euo pipefail
    host="{{ host }}"
    target="{{ target }}"
    remote_dir="$(ssh -- "$host" "mkdir -p {{ remote-build-base }} && mktemp -d {{ remote-build-base }}/rbw.XXXXXX")"
    cleanup() {
      ssh -- "$host" rm -rf -- "$remote_dir"
    }
    trap cleanup EXIT
    just _sync "$host" "$remote_dir"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c env RUSTDOCFLAGS=-Dwarnings cargo doc --locked --all-features --target '$target'"
    ssh -- "$host" "cd '$remote_dir' && {{ remote-cargo-env }} nix shell {{ remote-cargo-tools }} -c cargo test --locked --doc --all-features --target '$target'"

# Format Rust and justfile sources.
format:
    cargo fmt --all
    just --fmt

# Check Rust and justfile formatting.
format-check:
    cargo fmt --all -- --check
    just --fmt --check

# Run cargo-deny locally; it only analyzes dependency metadata.
deny:
    cargo deny --all-features check

# Run the full local/remote validation suite.
check: format-check cargo-check clippy deny test doc

# Bump the version in Cargo.toml and Cargo.lock, date the changelog, commit.
release-prepare version:
    #!/usr/bin/env bash
    set -euo pipefail
    version="{{ version }}"
    # Bump Cargo.toml
    sed -i.bak -E "0,/^version = \"[^\"]*\"$/s//version = \"$version\"/" Cargo.toml && rm Cargo.toml.bak
    # Bump the rbw package entry in Cargo.lock
    perl -i -0pe "s/(name = \"rbw\"\nversion = \")[^\"]*(\")/\${1}${version}\${2}/" Cargo.lock
    # Date the top unreleased or first entry in CHANGELOG.md
    today="$(date -u +%Y-%m-%d)"
    sed -i.bak -E "0,/## \[Unreleased\]/s//## [$version] - $today/" CHANGELOG.md || true
    sed -i.bak -E "0,/## \[$version\] - [0-9-]*/s//## [$version] - $today/" CHANGELOG.md || true
    rm -f CHANGELOG.md.bak
    git add Cargo.toml Cargo.lock CHANGELOG.md
    git commit -m "chore: bump version to $version"

# Push a GPG-signed vVERSION tag once CI is green for HEAD.
release-tag:
    #!/usr/bin/env bash
    set -euo pipefail
    version="$(grep '^version = ' Cargo.toml | head -1 | sed 's/version = "\(.*\)"/\1/')"
    git tag -s -a "v$version" -m "v$version"
    echo "Tagged v$version — push with: git push origin v$version"

# Remove Cargo's build output.
clean:
    cargo clean

# Remove all temporary and stale remote build directories.
clean-remote host=default-host:
    ssh -- "{{ host }}" "rm -rf -- {{ remote-build-base }}"

[private]
_sync host remote_dir:
    rsync -az --delete --exclude target --exclude .git ./ "{{ host }}:{{ remote_dir }}/"

[private]
_fetch target host profile remote_dir:
    mkdir -p "target/{{ target }}/{{ profile }}"
    rsync -az "{{ host }}:{{ remote_dir }}/target/{{ target }}/{{ profile }}/rbw" "target/{{ target }}/{{ profile }}/"
    rsync -az "{{ host }}:{{ remote_dir }}/target/{{ target }}/{{ profile }}/rbw-agent" "target/{{ target }}/{{ profile }}/"
