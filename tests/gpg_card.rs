//! The virtual OpenPGP card with real keys made by gpg: its data objects
//! match what gpg says about the keys, and its signatures and ECDH answers
//! check out.

use std::path::Path;
use std::process::{Command, Stdio};

use rbw::openpgp_card::{Card, CardInfo, Step, Verified};

/// Runs gpg in `home` and returns its status and stdout.
fn gpg(home: &Path, args: &[&str]) -> (bool, Vec<u8>) {
    let output = Command::new("gpg")
        .arg("--homedir")
        .arg(home)
        .args(["--batch", "--no-tty"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    if !output.status.success() {
        eprintln!(
            "gpg {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    (output.status.success(), output.stdout)
}

/// The `fpr` and `grp` records of a `--with-colons --with-keygrip` listing,
/// in order.
fn records(listing: &[u8], kind: &str) -> Vec<String> {
    String::from_utf8_lossy(listing)
        .lines()
        .filter_map(|line| line.strip_prefix(kind))
        .filter_map(|rest| rest.trim_matches(':').rsplit(':').next())
        .map(str::to_string)
        .collect()
}

fn command(card: &mut Card, apdu: &[u8]) -> Step {
    card.command(apdu)
}

fn reply(card: &mut Card, apdu: &[u8]) -> Vec<u8> {
    match command(card, apdu) {
        Step::Reply(reply) => reply,
        _ => panic!("expected a reply to {apdu:02X?}"),
    }
}

/// Runs a PSO or INTERNAL AUTHENTICATE through the card and `key`.
fn operate(
    card: &mut Card,
    key: &[u8],
    passphrase: Option<&str>,
    apdu: &[u8],
) -> Vec<u8> {
    let Step::Operate {
        slot,
        keygrip,
        data,
    } = command(card, apdu)
    else {
        panic!("expected an operation");
    };
    let result = if slot == rbw::openpgp_card::Slot::Decrypt {
        rbw::gpg::decipher(key, passphrase, &keygrip, &data)
            .unwrap()
            .to_vec()
    } else {
        rbw::gpg::sign(key, passphrase, &keygrip, &data).unwrap()
    };
    let reply = card.operated(Some(&result));
    assert_eq!(&reply[reply.len() - 2..], &[0x90, 0x00]);
    reply[..reply.len() - 2].to_vec()
}

fn short_apdu(header: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut apdu = header.to_vec();
    apdu.push(u8::try_from(data.len()).unwrap());
    apdu.extend_from_slice(data);
    apdu.push(0);
    apdu
}

#[test]
fn card_signs_and_decrypts_with_gpg_keys() {
    if Command::new("gpg").arg("--version").output().is_err() {
        eprintln!("gpg is not installed; skipped");
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("rbw-gpg-card")
        .tempdir()
        .unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(
        &home,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let make = |passphrase: &str, args: &[&str]| {
        let mut all =
            vec!["--pinentry-mode", "loopback", "--passphrase", passphrase];
        all.extend_from_slice(args);
        assert!(gpg(&home, &all).0);
    };
    make(
        "pass phrase",
        &[
            "--quick-gen-key",
            "Ed Example <ed@example.org>",
            "ed25519",
            "sign",
            "never",
        ],
    );
    let listing = |user: &str| {
        gpg(&home, &["--with-colons", "--with-keygrip", "-K", user]).1
    };
    let ed = records(&listing("ed@example.org"), "fpr:")[0].clone();
    make(
        "pass phrase",
        &["--quick-add-key", &ed, "cv25519", "encr", "never"],
    );
    make(
        "",
        &[
            "--quick-gen-key",
            "Rsa <rsa@example.org>",
            "rsa2048",
            "sign,encr",
            "never",
        ],
    );
    let export = |passphrase: &str, user: &str| {
        let (ok, key) = gpg(
            &home,
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                passphrase,
                "--export-secret-keys",
                user,
            ],
        );
        assert!(ok);
        key
    };
    let ed_key = export("pass phrase", "ed@example.org");
    let rsa_key = export("", "rsa@example.org");
    let ed_listing = listing("ed@example.org");
    let rsa_listing = listing("rsa@example.org");
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(&home)
        .args(["--kill", "gpg-agent"])
        .status();

    // The parts are what gpg says they are.
    let ed_parts = rbw::gpg::parts(&ed_key).unwrap();
    let hex = |bytes: &[u8]| rbw::gpg::hex(bytes);
    assert_eq!(
        ed_parts
            .iter()
            .map(|p| hex(&p.fingerprint))
            .collect::<Vec<_>>(),
        records(&ed_listing, "fpr:")
    );
    assert_eq!(
        ed_parts.iter().map(|p| hex(&p.keygrip)).collect::<Vec<_>>(),
        records(&ed_listing, "grp:")
    );
    assert_eq!(rbw::gpg::holder(&ed_key).as_deref(), Some("Ed Example"));

    let tries = || std::sync::Arc::new(std::sync::atomic::AtomicU8::new(3));
    let mut card = Card::new(CardInfo::new("ed", "Ed", &ed_parts), tries());
    let select = [0, 0xA4, 4, 0, 6, 0xD2, 0x76, 0, 1, 0x24, 1];
    assert_eq!(reply(&mut card, &select), [0x90, 0x00]);
    let fingerprints = reply(&mut card, &[0, 0xCA, 0, 0xC5, 0]);
    assert_eq!(&fingerprints[..20], &ed_parts[0].fingerprint);
    assert_eq!(&fingerprints[20..40], &ed_parts[1].fingerprint);
    let Step::Verify { .. } =
        command(&mut card, &short_apdu([0, 0x20, 0, 0x81], b"master"))
    else {
        panic!("expected a PIN check");
    };
    card.verified(&Verified::Correct);
    let Step::Verify { .. } =
        command(&mut card, &short_apdu([0, 0x20, 0, 0x82], b"master"))
    else {
        panic!("expected a PIN check");
    };
    card.verified(&Verified::Correct);

    // Ed25519: the card signs the hash it is given.
    let hash = [0x5A; 32];
    let signature = operate(
        &mut card,
        &ed_key,
        Some("pass phrase"),
        &short_apdu([0, 0x2A, 0x9E, 0x9A], &hash),
    );
    let rbw::gpg::Algorithm::Ed25519 { point } = &ed_parts[0].algorithm
    else {
        panic!("expected Ed25519");
    };
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(
        &<[u8; 32]>::try_from(point.as_slice()).unwrap(),
    )
    .unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
    verifying.verify_strict(&hash, &signature).unwrap();

    // Curve25519: the card answers the shared secret for the ephemeral
    // point in an ECDH cipher DO.
    let rbw::gpg::Algorithm::Cv25519 { point } = &ed_parts[1].algorithm
    else {
        panic!("expected Curve25519");
    };
    let ephemeral = [0x42; 32];
    let ephemeral_public =
        x25519_dalek::x25519(ephemeral, x25519_dalek::X25519_BASEPOINT_BYTES);
    let mut q = vec![0x40];
    q.extend_from_slice(&ephemeral_public);
    let mut cipher = vec![0x86, 33];
    cipher.extend_from_slice(&q);
    let mut cipher_do = vec![0x7F, 0x49, 35];
    cipher_do.extend_from_slice(&cipher);
    let mut cipher = vec![0xA6, 38];
    cipher.extend_from_slice(&cipher_do);
    let shared = operate(
        &mut card,
        &ed_key,
        Some("pass phrase"),
        &short_apdu([0, 0x2A, 0x80, 0x86], &cipher),
    );
    let expected = x25519_dalek::x25519(
        ephemeral,
        <[u8; 32]>::try_from(point.as_slice()).unwrap(),
    );
    assert_eq!(shared, expected);

    // A wrong passphrase in the vault fails the operation.
    let Step::Operate { keygrip, data, .. } =
        command(&mut card, &short_apdu([0, 0x2A, 0x9E, 0x9A], &hash))
    else {
        panic!("expected an operation");
    };
    assert!(rbw::gpg::sign(&ed_key, Some("wrong"), &keygrip, &data).is_err());
    assert_eq!(card.operated(None), [0x6F, 0x00]);

    // RSA: the card pads the DigestInfo it is given.
    let rsa_parts = rbw::gpg::parts(&rsa_key).unwrap();
    assert_eq!(
        rsa_parts
            .iter()
            .map(|p| hex(&p.keygrip))
            .collect::<Vec<_>>(),
        records(&rsa_listing, "grp:")
    );
    let mut card =
        Card::new(CardInfo::new("rsa", "Rsa", &rsa_parts), tries());
    let Step::Verify { .. } =
        command(&mut card, &short_apdu([0, 0x20, 0, 0x81], b"master"))
    else {
        panic!("expected a PIN check");
    };
    card.verified(&Verified::Correct);
    let mut digest_info = vec![
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    digest_info.extend_from_slice(&hash);
    let signature = operate(
        &mut card,
        &rsa_key,
        None,
        &short_apdu([0, 0x2A, 0x9E, 0x9A], &digest_info),
    );
    let rbw::gpg::Algorithm::Rsa { n, e } = &rsa_parts[0].algorithm else {
        panic!("expected RSA");
    };
    assert_eq!(signature.len(), n.len());
    let bits = u32::try_from(n.len() * 8).unwrap();
    let public = rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice(n, bits).unwrap(),
        rsa::BoxedUint::from_be_slice(e, bits).unwrap(),
    )
    .unwrap();
    public
        .verify(
            rsa::Pkcs1v15Sign::new_unprefixed(),
            &digest_info,
            &signature,
        )
        .unwrap();
}
