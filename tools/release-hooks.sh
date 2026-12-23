#!/usr/bin/env bash
# Project-specific hook for the release workflow.
# Bumps Cargo.toml and Cargo.lock (the standard cargo_bump_version does
# Cargo.toml; this extends it to keep Cargo.lock in sync).

# Keep the base Cargo bump and extend it.
eval "$(declare -f bump_version | sed '1s/^bump_version/cargo_bump_version/')"

bump_version() {
  local version="$1" root
  root="$(repo_root)"
  cargo_bump_version "$version" || return 1
}

release_files() {
  printf '%s\n' Cargo.toml Cargo.lock
}
