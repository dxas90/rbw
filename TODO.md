# TODO

## Open items

- **V2 encryption**: Bitwarden's newer per-item/account encryption scheme,
  server-gated at client version ≥ 2025.11.0. `BITWARDEN_CLIENT_VERSION` in
  `src/api.rs` must stay below that threshold until this is implemented —
  bumping it without V2 support would cause the server to send data that
  rbw cannot decrypt.

- **Config → Home Manager parity**: every new `config.yaml` option should
  have a matching Nix option in the Home Manager module. Add the Nix option
  in the same change that adds the config option.
