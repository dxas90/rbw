//! `rbw gpg`: GnuPG with the GPG keys of the vault, which rbw-agent offers
//! as virtual OpenPGP cards (`rbw::openpgp_card`).

use super::*;

/// Imports the public keys of the vault's GPG keys into gpg's keyring.
pub fn gpg_import() -> anyhow::Result<()> {
    unlock(None, None)?;
    let db = load_db()?;
    let features = crate::item_settings::features();
    let mut keys = Vec::new();
    for entry in &db.entries {
        if !matches!(entry.data, rbw::db::EntryData::SecureNote)
            || entry.fields.is_empty()
        {
            continue;
        }
        let decrypted = decrypt_cipher(entry)?;
        let data = crate::item_settings::item_data(
            &decrypted.fields,
            &decrypted.data,
            &features,
        );
        let Some(private_key) = data.gpg_key.and_then(|key| key.private_key)
        else {
            continue;
        };
        let private_key = zeroize::Zeroizing::new(private_key);
        match (
            rbw::gpg::public_key_armored(private_key.as_bytes()),
            rbw::gpg::fingerprint(private_key.as_bytes()),
        ) {
            (Ok(armored), Ok(fingerprint)) => {
                println!("{fingerprint}  {}", decrypted.name);
                keys.push(rbw::gpg::PublicKey {
                    armored,
                    fingerprint,
                });
            }
            (Err(e), _) | (_, Err(e)) => {
                eprintln!(
                    "rbw gpg: skipping the key of {}: {e:#}",
                    decrypted.name
                );
            }
        }
    }
    anyhow::ensure!(!keys.is_empty(), "the vault has no GPG keys");
    rbw::gpg::import_public_keys(None, &keys)?;
    learn_cards();
    Ok(())
}

/// Has gpg-agent learn every card rbw-agent offers, so each key gets a stub
/// that points at its card. scdaemon serves one card at a time (the one
/// `gpg --card-status` shows), and gpg-agent only learns that one on its
/// own. Without `--force`, so a key gpg-agent already holds itself is never
/// replaced by a stub.
fn learn_cards() {
    let Ok(config) = rbw::config::Config::load() else {
        return;
    };
    if !config.gpg_card.enable {
        return;
    }
    let cards: Vec<rbw::openpgp_card::CardInfo> =
        std::fs::read(rbw::dirs::gpg_cards_file())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default();
    for card in cards.iter().take(usize::from(config.gpg_card.cards())) {
        let serial = card_serial(card);
        let learned = std::process::Command::new("gpg-connect-agent")
            .args([&format!("scd switchcard {serial}"), "learn", "/bye"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output();
        match learned {
            Ok(output)
                if output.status.success()
                    && !String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .any(|line| line.starts_with("ERR")) =>
            {
                println!("learned card {serial}  {}", card.holder);
            }
            _ => eprintln!(
                "rbw gpg: gpg-agent could not learn card {serial} (is pcscd \
                 running and scdaemon set to disable-ccid?)"
            ),
        }
    }
}

/// The card's application id, as GnuPG names it.
fn card_serial(card: &rbw::openpgp_card::CardInfo) -> String {
    format!("D276000124010304FF00{}0000", rbw::gpg::hex(&card.serial()))
}

/// Lists the cards rbw-agent offers (as it last read them from the vault).
pub fn gpg_cards() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    if !config.gpg_card.enable {
        eprintln!(
            "rbw gpg: gpgCard.enable is off, so rbw-agent offers no cards"
        );
    }
    let cards: Vec<rbw::openpgp_card::CardInfo> =
        std::fs::read(rbw::dirs::gpg_cards_file())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default();
    if cards.is_empty() {
        eprintln!(
            "rbw gpg: no cards yet; rbw-agent reads them after the next \
             unlock or sync"
        );
    }
    let port = config.gpg_card.port();
    for (index, card) in cards.iter().enumerate() {
        let Ok(offset) = u16::try_from(index) else {
            break;
        };
        let offered = index < usize::from(config.gpg_card.cards());
        println!(
            "{}  {}  (port {}{})",
            card_serial(card),
            card.holder,
            port.saturating_add(offset),
            if offered {
                ""
            } else {
                ", not offered: raise gpgCard.cards"
            }
        );
        for (name, part) in
            ["sign", "decrypt", "authenticate"].iter().zip(&card.slots)
        {
            if let Some(part) = part {
                println!("  {name:<13}{}", rbw::gpg::hex(&part.fingerprint));
            }
        }
    }
    Ok(())
}
