# Special custom fields

Some things rbw knows about an item are kept on the item itself, as custom
fields with special names. That way they sync with the item, survive every
Bitwarden client, and can be set wherever a custom field can be set.

rbw honours three kinds:

- [**Settings**](#settings) for one item, such as "no master password for
  this item's passkeys".
- [**Relations**](#relations) between items: links, and a password that
  follows another item's.
- [**Keyguard's fields**](#keyguards-fields), so items edited in
  [Keyguard](https://keyguard.dev) keep working.

Each of them can be switched off in the config, see
[Switching them off](#switching-them-off).

## Naming

rbw's own fields are named `dev.pschmitt.rbw.<area>.<name>`, with the name
in camelCase like rbw's configuration keys (`passkey.skipPassword`). rbw
leaves any other name under `dev.pschmitt.rbw.` alone, so an older rbw keeps
what a newer one wrote.

## Settings

A setting is on when the field's value is exactly `true` (a checked boolean
field, or a text or hidden field holding `true`). Nothing else counts: `True`,
`yes`, `1` or `on` mean off. A tri-state setting also has an explicit `false`,
which means something else than no field; any other value counts as no
field.

| Field | Switch | What it does |
| --- | --- | --- |
| `dev.pschmitt.rbw.sshAgent.present` (tri-state) | `features.sshAgentPresentField` | On an SSH key: `true` makes rbw's SSH agent always offer it, `false` never. Without the field, once any key of the account says `true`, only those are offered; else `sshAgent` in the config decides. See [SSH agent](ssh-agent.md#choosing-which-keys-are-served). |
| `dev.pschmitt.rbw.passkey.skipPassword` | `features.passkeySkipPasswordField` | Use the item's passkeys, and create new ones in it, without the master password, also when the site requires user verification. Covers the browser extension and `rbw passkey remote`. It is `browser.passkeyAssumeVerified` and `passkeyRemoteSkipPassword` for this item alone. See [Passkeys](passkeys.md#per-item-settings). |

## Relations

A relation points at another item. Its value is the item's id, or
`keyguard://cipher/<id>` like Keyguard's links, and it must be a text field.
`rbw show`, the TUI and the extension show relations as the items they point
at, not as raw fields.

| Field | Switch | What it does |
| --- | --- | --- |
| `dev.pschmitt.rbw.follows` | `features.follows` | This login's password follows that item's: rbw copies the leader's new password into it whenever rbw changes it. Set it with `rbw follows set`, `F` in the TUI or the extension's *Related items*. See [Entries that share a password](usage.md#entries-that-share-a-password). |
| `dev.pschmitt.rbw.link.N` | `features.links` | Linked items, numbered from 1. `rbw follows set` adds one to the leader. |

rbw also reads the name it used before. When an item has both, the new name
takes precedence:

| Old field | Read as | Notes |
| --- | --- | --- |
| `rbw.follows` | `dev.pschmitt.rbw.follows` | rbw replaces it with the new name the next time it changes what the item follows. |

## Keyguard's fields

[Keyguard](https://keyguard.dev) keeps data that Bitwarden has no field for
in custom fields of its own. rbw honours these, each with its own switch in
`features.keyguardCompat`, and where rbw has its own field for the same
thing, rbw's takes precedence when an item has both:

| Field | Switch | What rbw does with it |
| --- | --- | --- |
| `keyguard.link.N` = `keyguard://cipher/<id>` | `features.keyguardCompat.links` (and `features.links`) | Keyguard's "Linked items". Read as `dev.pschmitt.rbw.link.N`, but only when the item has none of those. rbw writes them next to its own links, so Keyguard shows the items as linked, and "Referenced by" on the other one. |

Keyguard has more such fields. rbw does not honour them yet and shows them
as ordinary custom fields, so they stay as they are:

| Field | On | Keyguard keeps there |
| --- | --- | --- |
| `keyguard.passkeys` | login | The PRF secrets of the item's passkeys (hidden, JSON) |
| `keyguard.ssh.certificate` | SSH key | The key's SSH certificate |
| `keyguard.gpg.private_key.armored`, `keyguard.gpg.public_key.armored`, `keyguard.gpg.fingerprint` | secure note | A GPG key |
| `keyguard.environment.v1.part.N`, `keyguard.environment.v1.sha256` | secure note | An environment (variables) |
| `Custom Icon Name` | any item | The item's icon |
| any text field with an `ssh://` value | SSH key | An SSH bookmark |

Keyguard splits a value over about 3,500 bytes into `<name>.v1.part.N` fields
plus a `<name>.v1.sha256` checksum.

## Setting a field

- **Browser extension:** settings are switches in the item's *Advanced*
  section of the editor, relations are in its *Related items* section.
  Neither shows up in the list of custom fields.
- **TUI:** `O` on an item opens its settings, with a checkbox each; space
  toggles (a tri-state setting cycles on, off, default).
- **Command line:** `rbw edit --setting` takes the short name, without the
  `dev.pschmitt.rbw.` prefix, and `on`, `off` or `default` (which removes the
  field; `off` does too for a setting that is only on or off). It saves
  without an editor, can be repeated, and completes in bash, zsh and fish:

  ```shell
  rbw edit Kanidm --setting passkey.skipPassword=on
  rbw edit github --setting sshAgent.present=on
  rbw follows set 'SSO portal' --leader 'Example (work)'
  ```

  `rbw show` lists an item's settings in a section of their own.

- **Bitwarden's web vault or another client:** add a custom field with that
  name (a boolean field for a setting, a text field for a relation).

To remove a setting, delete the field or set it to `false`.

## Switching them off

rbw honours each field only while its switch in the `features` block of the
config is on, which it is by default. A switched-off field is an ordinary
custom field again: rbw neither acts on it nor writes it, the UIs list it
with the other custom fields, and the extension's editor drops its switch.
With `features.follows` off, `rbw follows set` refuses and passwords are no
longer copied to followers.

`features.keyguardCompat.enabled` switches off all of Keyguard's fields at
once; each other key in that group switches off one of them. Every field rbw
honours in the future gets a switch: rbw's own in `features`, Keyguard's in
`features.keyguardCompat`.

The keys, `rbw config` commands and the Home Manager form are in
[Configuration](configuration.md#features).
