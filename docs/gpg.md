# GPG keys as smartcards

rbw-agent offers each GPG key of the vault to GnuPG as an OpenPGP
smartcard: a virtual card in a virtual card reader (vsmartcard's `vpcd`
driver for pcscd). GnuPG's own scdaemon and gpg-agent use it exactly like a
key on a YubiKey: gpg signs and decrypts with it, `gpg --card-status` shows
it, and the secret key never leaves the vault. Nothing of your GnuPG setup
is replaced: gpg-agent keeps its configuration, its own keys and its
pinentry, and real smartcards keep working next to the virtual ones.

The card's PIN is your master password. Entering it unlocks the vault if
it is locked.

## Keys in the vault

A GPG key lives in a secure note, in its custom fields
([Special custom fields](special-custom-fields.md#item-data)). Put one into
a secure note with `rbw edit`:

```sh
gpg --export-secret-keys 0123456789ABCDEF > key.gpg
rbw edit 'GPG key' --gpg-private-key key.gpg --gpg-passphrase passphrase.txt
shred -u key.gpg passphrase.txt
```

`--gpg-private-key` takes the key binary or ASCII-armored and fills in its
public key and fingerprint. A key protected with a passphrase needs
`--gpg-passphrase` (a file holding it; `-` reads stdin): the card unlocks
the key with it, since the card's own PIN is the master password. When the
note already holds the passphrase in a field of its own, point at that
field instead of copying it
([references](special-custom-fields.md#references)):

```sh
rbw edit 'GPG key' --gpg-private-key key.gpg --ref gpg.passphrase='#passphrase'
``` A key
that [Keyguard](https://keyguard.dev) added (`keyguard.gpg.*`) works the
same; Keyguard only takes keys without a passphrase.

Each key becomes one card. Its three slots hold the newest part of the key
that may sign, decrypt and authenticate (by the key flags of its
signatures). RSA, Ed25519 and Curve25519 keys work. The keys of the primary
account are used.

## Setup

Three pieces: pcscd with the vpcd reader (system), the cards in rbw-agent,
and scdaemon reading cards through pcscd.

### NixOS and Home Manager

In the NixOS configuration, with rbw's flake as the input `rbw`:

```nix
imports = [ inputs.rbw.nixosModules.gpg-card ];
programs.rbw.gpgCard.enable = true;
```

This enables pcscd with one vpcd reader (two cards) on 127.0.0.1, from
port 35963. `programs.rbw.gpgCard.cards` gives more (two per reader).

In Home Manager:

```nix
programs.rbw.gpgCard.enable = true;
```

This sets `gpgCard.enable` in rbw's config and `disable-ccid` in
`programs.gpg.scdaemonSettings`, so that scdaemon reads every card through
pcscd. `programs.gpg` and `services.gpg-agent` stay as they are.

### Elsewhere

1. Install pcscd and vsmartcard's vpcd, and give pcscd a reader that
   connects to rbw-agent, in `/etc/reader.conf.d/rbw` (the address makes
   vpcd connect to rbw-agent instead of opening a port of its own):

   ```
   FRIENDLYNAME "rbw"
   DEVICENAME   127.0.0.1:35963
   LIBPATH      /usr/lib/pcsc/drivers/serial/libifdvpcd.so
   CHANNELID    35963
   ```

   The reader's two slots are the ports 35963 and 35964.
2. Turn the cards on: `rbw config set gpgCard.enable true`, then
   `rbw stop-agent`.
3. Put `disable-ccid` into `scdaemon.conf` of your GnuPG home, and
   `gpgconf --kill scdaemon`.

`gpgCard.port` and `gpgCard.cards` change the first port and the number of
cards; they must match the readers pcscd has.

## Using it

gpg needs the public keys in its keyring, and gpg-agent needs to know which
card holds which key:

```sh
rbw gpg import       # the public keys, trusted ultimately; learns every card
rbw gpg cards        # the cards rbw-agent offers, and their ports
```

`rbw gpg import` also has gpg-agent learn each card, so every key gets a
stub that points at its card. scdaemon serves one card at a time:
`gpg --card-status` shows only that one, and learns only that one, so with
several cards run `rbw gpg import` again rather than `gpg --card-status`
after adding a key. `gpg-connect-agent 'scd getinfo all_active_apps' /bye`
lists every card scdaemon sees. From then on, gpg asks for the card's PIN
(your master password) when it signs or decrypts; gpg-agent may cache it
like the PIN of any card. The card stays unlocked until scdaemon resets it.

pcscd lets only an active local session use the cards (polkit): over SSH,
gpg works with them only through a gpg-agent that was started in your
desktop session, as the systemd user socket does.

A key that gpg-agent holds itself (one you imported with its secret key)
stays gpg-agent's: it uses its own copy before a card. To use the card
instead, remove the local secret key from gpg-agent.

## How it works

- rbw-agent listens on 127.0.0.1, one port per card, and pcscd's vpcd
  reader connects to it. It only talks to pcscd (root, or its own
  `pcscd` user) and your own user; other local users are refused. Like
  with a plugged-in YubiKey, anyone who can use pcscd sees the cards, and
  the PIN guards them.
- The cards are there while the vault is locked: rbw-agent keeps their
  public data in its cache directory (`gpg-cards.json`) and reads it from
  the vault again after each unlock and sync.
- Three wrong PINs block a card until the vault is unlocked another way
  (`rbw unlock`).
- Each PIN check, signature and decryption is in the
  [audit log](audit-log.md) as a `gpg-card` event.

## What it does not do

The vault's keys are used, not managed through the card: generating,
importing and changing the PIN of a card are refused (`gpg --card-edit` can
look, not change). Keys go into the vault with `rbw edit`.
