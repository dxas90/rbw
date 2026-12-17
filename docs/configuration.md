# Configuration

Configuration is YAML with camelCase keys. `rbw config show` prints the
readable YAML form by default; pass `--json` for JSON. The complete file can
be edited with `rbw config edit`.

The main sections are:

* `accounts` and `primaryAccount`: account connection settings use keys such
  as `ssoId`, `baseUrl`, `identityUrl`, `uiUrl`, `notificationsUrl`, and
  `clientCertPath` (path to a PEM-encoded client certificate for mutual TLS
  authentication with the Bitwarden server). Per-account unlock settings live
  under `unlock`, and account exclusions under `excludeFrom`, and the account's `color`.
* `extraHeaders` (default empty): additional HTTP headers sent with every API
  request.  Useful when the server sits behind a reverse proxy that requires
  header-based authentication (e.g. Cloudflare Access).  Format:
  `[["Header-Name", "value"], ...]`.  Set with
  `rbw config set extraHeaders '[["Cf-Access-Client-Id","xxx"],["Cf-Access-Client-Secret","yyy"]]'`.
* `biometricUnlock` (default `false`): if `true`, `rbw-agent` will first try
  to unlock using the Bitwarden desktop app's biometric unlock channel — the
  same protocol the official browser extension uses.  The desktop app must be
  running with "browser integration" and biometric unlock enabled; it will
  show the OS biometric prompt.  If the desktop app is unavailable or the
  unlock fails, `rbw` falls back to Touch ID / YubiKey / pinentry as usual.
  Note: this relies on an internal Bitwarden protocol that may change between
  desktop app releases.
* `agent`: `syncInterval` controls background synchronization and
  `lockTimeout` controls how long unlocked keys remain in memory.
* `upgrade`: `autoRestart` replaces a running agent older than `rbw` with the
  new `rbw-agent`, keeping every account unlocked, on the first `rbw` command
  after an upgrade (`rbw agent restart --if-outdated`; the Home Manager module
  also runs that on activation). Off by default: an older agent keeps running
  until `rbw agent restart`. `lockOnChange` (paranoia, off by default) locks
  every account instead when rbw's binaries change under a running agent: one
  of the `rbw*` files next to the agent's binary changes or disappears, or an
  rbw client from another build (another directory, such as a new Nix store
  path after an upgrade) or from a changed file talks to it. The new state is
  then trusted, so each change locks once. A re-exec (`autoRestart`,
  `rbw agent restart`) then never keeps the keys either. Every rbw program
  that talks to the agent must come from the agent's installation, or each
  other build locks it once. Linux only.
* `audit`: local security event logging, enabled by default; `retentionDays`
  keeps 15 calendar days by default (valid range: 1–3650). See
  [Audit log](audit-log.md) for event coverage and privacy details.
* `sshAgent`: which SSH keys the agent's ssh agent serves: `keys` (item
  names with `*`/`?` wildcards, or ids), `folders` (folder names) and
  `field` (a custom field that must be explicitly true). With none set, every
  key is served. `confirmSign` (default false) asks for a pinentry
  confirmation before signing each SSH signature request. See [SSH agent](ssh-agent.md).
* `gpgCard`: `enable` offers the vault's GPG keys to GnuPG as virtual
  OpenPGP smartcards through pcscd's vpcd reader; `port` is the first port
  (default 35963), `cards` how many cards (default 2). Read when rbw-agent
  starts. See [GPG keys as smartcards](gpg.md).
* `pinentry`: `command` selects the pinentry executable and `timeout` sets
  its input timeout.
* `tui`: `lockTimeout` controls inactivity locking and `keys` contains
  camelCase action names such as `forceQuit` and `copyPassword`. Newer
  actions and their default keys: `copyField` (`c`, pick any field to copy),
  `showHistory` (`H`, password history), `moveToFolder` (`m`), `restore`
  (`R`, bring back a trashed item), `cycleTrashFilter` (`T`),
  `editCollections` (`C`), `followPassword` (`F`, follow another login's
  password), `showPasskeys` (`P`), `itemSettings` (`O`, the item's
  [settings](special-custom-fields.md)) and `openSends` (`W`). The
  passkey list and the Sends view have their own actions, active only there:
  `passkeyClose`, `passkeyMoveDown`, `passkeyMoveUp` (also close and move
  in the item settings), `passkeyDelete`, `itemSettingToggle` (`space`,
  `enter`),
  `sendClose`, `sendMoveDown`, `sendMoveUp`, `sendNew`, `sendNewFile`,
  `sendEdit`, `sendCopyLink` and `sendDelete`.
* `hide`: `archived` and `trashed` control default list/search visibility.
* `features`: switches for what rbw honours on items, all on by default; see
  [Features](#features).
* `termux.keyAlias`: the default Android Keystore alias; the
  `RBW_TERMUX_KEY_ALIAS` environment variable overrides it.
* `fzf`: `enabled` picks ambiguous matches with fzf even without `--fzf`
  (on a terminal only), and `options` adds fzf options after rbw's defaults;
  the `RBW_FZF_OPTS` environment variable overrides `options`.
* `passwordGen`: the default generation policy, used by `rbw gen`,
  `rbw create --generate`, the TUI (`^G`, and `S` to edit it) and the browser
  extension. It mirrors Bitwarden's generator. Passwords: `length`,
  `uppercase`, `lowercase`, `numbers` and `special` (each on unless set to
  `false`), `minNumbers`, `minSpecial` and `avoidAmbiguous` (leaves out
  `I l 1 O 0`). Passphrases (`diceware: true`): `words`, `separator`
  (default a space), `capitalize` and `includeNumber`. The original keys
  keep working: `noSymbols` (special off), `onlyNumbers` (digits only),
  `nonconfusables` (the 24-character legacy alphabet) and `diceware` (a
  passphrase; `length` counts words unless `words` is set). Settings that
  cannot work (every set off, minimums above the length) make generation
  fail with an explanation. Every key is also an `rbw config set
  passwordGen.KEY` key and a `programs.rbw.settings.passwordGen` option.
* `clipboard`: one of `auto`, `system`, or `osc52`. `system` goes through
  the agent; `osc52` writes the escape sequence to the controlling terminal
  (`/dev/tty`, never to stdout, so `rbw get x -c | tee f` and
  `ssh host 'rbw get x -c > f'` stay clean). Without a controlling terminal
  (a plain `ssh host rbw get x -c`) OSC 52 isn't used.
* `clipboardClearAfter`: seconds after which `rbw-agent` clears a value it
  copied to the system clipboard (`-c`, the TUI, the browser extension's
  native copies), default `30`, `0` never. It only clears if the clipboard
  still holds what the agent put there (it keeps a keyed hash of the value,
  not the value, to compare), so something you copied meanwhile stays. The
  agent also clears it when it locks. A restart of the agent in place forgets
  a pending clear. OSC 52 can't be cleared: the terminal never says what its
  clipboard holds, so the value stays until you copy something else.
  `rbw config set clipboardClearAfter 60` changes it.
* `passkeyCounter`: `false` by default. When `true`, `rbw passkey` starts
  tracking a signature counter on passkeys that have none (counter 0). Off,
  counter 0 stays 0, as in Bitwarden's own clients, so every client can still
  sign in; passkeys that already carry a counter keep advancing it either way.
  See [Passkeys](passkeys.md#signature-counter-and-authenticator-id).
* `passkeyRemoteSkipPassword`: `false` by default. When `true`,
  `rbw passkey remote` does not ask for the master password before it approves
  a sign-in on another device. Off, it asks every time, unless it had to
  unlock the vault for that run. See [Passkeys](passkeys.md).
* `browser`: native messaging access and passkey behavior of the browser
  extension. `clients` is the allowlist of browsers (see
  [Browser extension](browser.md)); `passkeyAaguid` is the authenticator ID
  reported when the extension registers a passkey (a UUID; see
  [Passkeys](passkeys.md#signature-counter-and-authenticator-id));
  `passkeyAssumeVerified` and `fingerprintAutoStart` are described in
  [Browser extension](browser.md).
* `aliases`: a list of shortcut names for `rbw get`. Each entry has an
  `alias` (a single name, or a list of names sharing the same target), an
  `item` (name or UUID, matched the same way as `rbw get NAME`), and
  optional `account`, `field`, `collection`, and `org` keys:

  ```yaml
  aliases:
    - alias: [gpg, gnupg]
      account: work   # unset, "primary", or "default" all mean the primary account
      item: GPG key
      field: passphrase
  ```

  `rbw get gpg` (and `rbw get gnupg`) then behaves like
  `rbw get --field passphrase "GPG key"` against the `work` account. Alias
  resolution only applies to a bare `rbw get NAME` -- passing
  `--user`/`--folder`/`--collection`/`--org` skips it in favor of a normal
  search -- and can be disabled entirely with `rbw get --no-alias NAME`.
  With `--verbose`, a resolved alias logs which account/item/field it
  expanded to.

Scalar settings can also be changed with dotted paths, for example
`rbw config set pinentry.command pinentry-curses` or
`rbw config set agent.lockTimeout 3600`.

## Features

The `features` block switches off things rbw does that you may not want.
Today these are the [special custom fields](special-custom-fields.md) rbw
honours on items: each has a switch of its own, and Keyguard's fields have a
group with one switch for all of them. Everything is on by default, so the
block is only needed to turn something off.

```yaml
features:
  passkeySkipPasswordField: true
  sshAgentPresentField: true
  follows: true
  links: true
  tags: true
  icon: true
  sshCertificate: true
  sshBookmarks: true
  passkeyPrf: true
  gpgKey: true
  environment: true
  fieldRefs: true
  keyguardCompat:
    enabled: true
    links: true
    tags: true
    icon: true
    sshCertificate: true
    sshBookmarks: true
    passkeyPrf: true
    gpgKey: true
    environment: true
```

| Key | Default | Off means |
| --- | --- | --- |
| `passkeySkipPasswordField` | `true` | `dev.pschmitt.rbw.passkey.skipPassword` on an item is ignored: its passkeys ask for the master password like any other (unless `browser.passkeyAssumeVerified` or `passkeyRemoteSkipPassword` say otherwise). The extension's editor drops the switch. |
| `sshAgentPresentField` | `true` | `dev.pschmitt.rbw.sshAgent.present` on SSH keys is ignored: the `sshAgent` config alone decides which keys the agent offers. |
| `follows` | `true` | `dev.pschmitt.rbw.follows` (and the old `rbw.follows`) is ignored: no password is copied to followers, `rbw follows` lists none, `rbw follows set` refuses. |
| `links` | `true` | Item links are ignored and not written: rbw's `dev.pschmitt.rbw.link.N`, and Keyguard's `keyguard.link.N` too. |
| `tags` | `true` | Tags (`dev.pschmitt.rbw.tag`) are ignored: they are listed as custom fields. Keyguard's field of the same kind too. |
| `icon` | `true` | The icon field (`dev.pschmitt.rbw.icon`) is ignored. Keyguard's field of the same kind too. |
| `sshCertificate` | `true` | An SSH key's certificate (`dev.pschmitt.rbw.ssh.certificate`) is ignored. Keyguard's field of the same kind too. |
| `sshBookmarks` | `true` | An SSH key's bookmarks (`dev.pschmitt.rbw.ssh.bookmark.<label>`) are ignored. Keyguard's field of the same kind too. |
| `passkeyPrf` | `true` | The PRF secrets of passkeys (`dev.pschmitt.rbw.passkey.prf`) are ignored. Keyguard's field of the same kind too. |
| `gpgKey` | `true` | A GPG key in a secure note (`dev.pschmitt.rbw.gpg.*`) is ignored. Keyguard's field of the same kind too. |
| `environment` | `true` | An environment in a secure note (`dev.pschmitt.rbw.environment`) is ignored. Keyguard's field of the same kind too. |
| `fieldRefs` | `true` | References are not followed: a `<field>.ref` field ([Special custom fields](special-custom-fields.md#references)) is a plain custom field, and `rbw edit --ref` refuses. |
| `keyguardCompat.enabled` | `true` | None of Keyguard's fields is honoured or written, whatever the other `keyguardCompat` keys say. |
| `keyguardCompat.links` | `true` | Keyguard's item links, `keyguard.link.N`, are ignored and not written; rbw's own links still work. |
| `keyguardCompat.tags` | `true` | Keyguard's `Tag` is ignored and not written; rbw's own field still works. |
| `keyguardCompat.icon` | `true` | Keyguard's `Custom Icon Name` is ignored and not written; rbw's own field still works. |
| `keyguardCompat.sshCertificate` | `true` | Keyguard's `keyguard.ssh.certificate` is ignored and not written; rbw's own field still works. |
| `keyguardCompat.sshBookmarks` | `true` | Keyguard's SSH bookmarks (text fields with an `ssh://` value) is ignored and not written; rbw's own field still works. |
| `keyguardCompat.passkeyPrf` | `true` | Keyguard's `keyguard.passkeys` is ignored and not written; rbw's own field still works. |
| `keyguardCompat.gpgKey` | `true` | Keyguard's `keyguard.gpg.*` is ignored and not written; rbw's own field still works. |
| `keyguardCompat.environment` | `true` | Keyguard's `keyguard.environment` is ignored and not written; rbw's own field still works. |

A field that is switched off is an ordinary custom field: rbw shows it in the
list of custom fields and leaves it as it is. Each field rbw honours in the
future gets a switch here, Keyguard's in `keyguardCompat`.

Each key is an `rbw config` key; `unset` turns it back on:

```shell
rbw config set features.keyguardCompat.enabled false
rbw config set features.passkeySkipPasswordField false
rbw config unset features.passkeySkipPasswordField
```

In Home Manager the same block lives under `programs.rbw.settings.features`:

```nix
programs.rbw.settings.features = {
  passkeySkipPasswordField = false;
  keyguardCompat.enabled = false;
};
```

The browser extension's native host reads changes within a few seconds; the
other commands read the config each time they run.

## Profiles

`rbw` supports different configuration profiles, which can be switched
between by using the `RBW_PROFILE` environment variable. Setting it to a name
(for example, `RBW_PROFILE=work` or `RBW_PROFILE=personal`) can be used to
switch between several different vaults - each will use its own separate
configuration, local vault, and agent.
