# Custom fields rbw uses

Some things rbw knows about an item are kept on the item itself, as custom
fields. That way they sync with the item and survive every Bitwarden client,
and you can set them wherever a custom field can be set: the browser
extension's editor, Bitwarden's web vault or another client, `rbw edit`.

## Naming

rbw's own fields are named `dev.pschmitt.rbw.<area>.<setting>`, with the
setting in camelCase like rbw's configuration keys (`passkey.skipPassword`).
rbw leaves any other name under `dev.pschmitt.rbw.` alone, so an older rbw
keeps what a newer one wrote.

- A **setting** is on when the field's value is `true`. A boolean field works,
  and so does text. Any other value, or no field, means off.
- A **relation** points at another item. Its value is the item's id, or
  `keyguard://cipher/<id>` like Keyguard's links. It must be a text field.

## Fields

| Field | Kind | What it does |
| --- | --- | --- |
| `dev.pschmitt.rbw.passkey.skipPassword` | setting | Use the item's passkeys, and create new ones in it, without the master password, also when the site requires user verification. Covers the browser extension and `rbw passkey remote`. This is `browser.passkeyAssumeVerified` and `passkeyRemoteSkipPassword` for this item alone. See [Passkeys](passkeys.md). |
| `dev.pschmitt.rbw.follows` | relation | This login's password follows that item's: rbw copies the password into it whenever rbw changes the leader's. See [Following a password](usage.md#entries-that-share-a-password). |
| `dev.pschmitt.rbw.link.N` | relation | Linked items, numbered from 1. `rbw show`, the TUI and the extension list them, and the items that link here, instead of the raw fields. |

## Fields from elsewhere

rbw also reads these, so items edited elsewhere keep working. When an item
has both, rbw's own field takes precedence.

| Field | Read as | Notes |
| --- | --- | --- |
| `rbw.follows` | `dev.pschmitt.rbw.follows` | The name rbw used before. rbw replaces it with the new name the next time it changes what the item follows. |
| `keyguard.link.N` | `dev.pschmitt.rbw.link.N` | [Keyguard](https://keyguard.dev)'s "Linked items", with values `keyguard://cipher/<id>`. Used only when the item has no `dev.pschmitt.rbw.link.N`. rbw keeps writing these alongside its own, so Keyguard shows the items as linked, and "Referenced by" on the other one. |

The extension's editor shows settings as switches (in the item's Advanced
section) and relations in its *Related items* section, not in the list of
custom fields.
