# Agent notes

## Private infrastructure details

Do not include private hostnames, device identifiers, network addresses or
topology here. Use placeholders and consult the private `brkn-infra` skill
for specific host or device details.


## Build/test

Don't run `cargo build`/`test`/`clippy` on the machine the agent runs on (it
may host live infra; see the `brkn-infra` skill). Do it on an ad-hoc `rworker`
(see the `rworker` skill) or a build host instead:

```sh
rsync -az --delete --exclude target --exclude .git ./ <host>:~/build/rbw/
nix shell nixpkgs#cargo nixpkgs#rustc nixpkgs#clippy nixpkgs#pkg-config \
  nixpkgs#openssl nixpkgs#gcc -c cargo <build|test|clippy>
```

Run `cargo fmt --all` before committing.


## Post-push CI follow-up

After every push, follow GitHub Actions for the exact pushed commit through
to completion. Inspect failing jobs, fix problems within the task's scope,
push the correction, and follow the new runs again. Do not stop at a
successful push or infer success from local checks, an older commit, or a
few passing jobs. If CI cannot finish because of an external blocker, report
the specific blocker and leave release and deployment actions pending.


## Unattended jobs (`services.rbw`, rbw-auto image)

Scheduled backups and mirrors (documented in `docs/auto.md`) run rbw itself:
`rbw backup`, `rbw mirror --config`, and `unlock.files` credentials.

The NixOS module is in `nix/services-module.nix` (exported as
`nixosModules.auto`); the container image is built from `auto/Dockerfile`.
Don't add wrapper scripts — put job logic into rbw itself. The image carries
rbw's version. Never rename the module's default users or state directories
(`rbw-backup`, `rbw-mirror`, `/var/lib/rbw-*`): deployed hosts keep their
state (device IDs, caches) there.


## Agent protocol

A client (`rbw`, `rbw-browser`) works with an `rbw-agent` of the same major
and the same or a newer minor (`rbw::protocol::compatible`), so an agent that
outlived an upgrade keeps serving clients running the previous release. That
only holds while the protocol (`src/protocol.rs`: actions, responses, their
fields) grows additively within a major:

- A protocol change needs at least a minor version bump, never a patch.
- Within a major, only add: new actions, new responses (sent only in reply to
  new actions), new fields as `Option` or `#[serde(default)]`. Never remove,
  rename, or change the meaning or type of an existing one; that needs a major
  bump.
- When a minor changes the protocol, add `tests/protocol/X.Y.json` with what
  it sends and receives (never edit a released one);
  `test_protocol_fixtures` keeps every earlier file working.


## Deploy

Never release a version with failing CI. Before tagging a release, verify
that every CI job (`build`, `fmt`, `clippy`, `deny`, `test`, `e2e`) has
completed successfully for the exact commit being released. Pending, running,
cancelled, or missing checks do not count as green. A version-bump commit may
be pushed to trigger CI. Fix failures and wait for green checks before
releasing.

Before every release, try to land open dependency PRs (Renovate): `gh pr
list`, merge those whose checks are green, let CI finish on the resulting
`main` before tagging. Leave out PRs with failing checks or major bumps that
need real work, and say which.

Release with `just release-prepare X.Y.Z` (bumps `Cargo.toml`, `Cargo.lock`,
and `CHANGELOG.md`, commits), then push `main` to trigger CI. Once all jobs
are green, run `just release-tag` to create a GPG-signed `vX.Y.Z` tag and
push it. The tag triggers the release workflow, which builds binaries and
publishes the GitHub release.

After the release workflow finishes: bump the flake pin in `nixos-config`
(`nix flake lock --update-input rbw`), deploy to the hosts that run rbw
(consult the `brkn-infra` skill for host names and roles), then commit and
push the lock bump.


## Ongoing TODOs

- Every `config.json` option (accounts, `unlock` policy, `exclude_from_list`,
  `tui_keybindings`, etc.) should stay configurable through the Home Manager
  module — when adding a new config option, add the matching Nix option in
  the same change.
- Add V2 encryption support (Bitwarden's newer per-item/account encryption
  scheme, server-gated by `MinimumClientVersionForV2Encryption = "2025.11.0"`
  in `bitwarden/server`'s `Constants.cs`). Until this lands, keep
  `BITWARDEN_CLIENT_VERSION` in `src/api.rs` below that threshold — bumping
  it without implementing V2 encryption would make the server start
  sending/expecting data rbw can't decrypt/encrypt correctly.
