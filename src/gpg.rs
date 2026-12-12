//! GPG keys from the vault, for rbw-agent's virtual OpenPGP cards
//! (`rbw::openpgp_card`).
//!
//! This module reads OpenPGP secret keys (with rpgp), describes their parts
//! the way an OpenPGP card does (algorithm, public key, fingerprint,
//! creation time, usage), and signs, authenticates and decrypts in the
//! formats a card answers in. Parts are named by libgcrypt's keygrip, as
//! gpg-agent names them. A passphrase-protected key is unlocked for each
//! operation and not kept unlocked.

use anyhow::Context as _;
use sha1::Digest as _;

/// What a key part of an OpenPGP key is, as an OpenPGP card describes it.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Algorithm {
    /// RSA: modulus and public exponent, big-endian, without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// Ed25519 (EdDSA): the 32-byte public point.
    Ed25519 { point: Vec<u8> },
    /// Curve25519 (ECDH): the 32-byte public point.
    Cv25519 { point: Vec<u8> },
}

/// A key part (the primary key or a subkey) of an OpenPGP secret key that
/// rbw can use. All of it is public.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
pub struct Part {
    /// libgcrypt's keygrip, which names the part for the operations below.
    pub keygrip: [u8; 20],
    /// The v4 fingerprint of the part.
    pub fingerprint: [u8; 20],
    /// The creation time, in seconds since the epoch.
    pub created: u32,
    pub algorithm: Algorithm,
    pub sign: bool,
    pub encrypt: bool,
    pub authenticate: bool,
}

const ED25519_OID: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const CV25519_OID: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

fn parse_secret(
    key: &[u8],
) -> anyhow::Result<pgp::composed::SignedSecretKey> {
    use pgp::composed::Deserializable as _;
    let text = std::str::from_utf8(key).ok().map(str::trim_start);
    if let Some(text) = text.filter(|t| t.starts_with("-----BEGIN PGP")) {
        let (key, _) = pgp::composed::SignedSecretKey::from_string(text)
            .context("not an OpenPGP secret key")?;
        Ok(key)
    } else {
        pgp::composed::SignedSecretKey::from_bytes(key)
            .context("not an OpenPGP secret key")
    }
}

/// An OpenPGP secret key, armored or binary, as armored text, which is how
/// rbw keeps it in a custom field. A protected key stays protected.
pub fn armor_secret_key(key: &[u8]) -> anyhow::Result<String> {
    parse_secret(key)?
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .context("could not armor the key")
}

/// The fingerprint of a secret key's primary key, as uppercase hex.
pub fn fingerprint(key: &[u8]) -> anyhow::Result<String> {
    use pgp::types::KeyDetails as _;
    Ok(hex(parse_secret(key)?.primary_key.fingerprint().as_bytes()))
}

/// The armored public key (with its user ids and signatures) of a secret
/// key, for gpg's keyring.
pub fn public_key_armored(key: &[u8]) -> anyhow::Result<String> {
    pgp::composed::SignedPublicKey::from(parse_secret(key)?)
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .context("could not write the public key")
}

/// The name of a secret key's first user id, without its email address:
/// a card's holder name.
pub fn holder(key: &[u8]) -> Option<String> {
    let key = parse_secret(key).ok()?;
    let user = key.details.users.first()?;
    let id = String::from_utf8_lossy(user.id.id()).into_owned();
    let name = id.split(" <").next().unwrap_or_default().trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// What the signatures on a key part say it may be used for, or `None`
/// when none of them has a key flags subpacket.
fn usage(
    signatures: &[&pgp::packet::Signature],
) -> Option<(bool, bool, bool)> {
    let mut found = None;
    for signature in signatures {
        let flags = signature.key_flags();
        if flags == pgp::packet::KeyFlags::default() {
            continue;
        }
        let (sign, encrypt, authenticate) =
            found.get_or_insert((false, false, false));
        *sign |= flags.sign();
        *encrypt |= flags.encrypt_comms() || flags.encrypt_storage();
        *authenticate |= flags.authentication();
    }
    found
}

/// The usable key parts of a secret key (primary key first). Nothing is
/// unlocked for this.
pub fn parts(key: &[u8]) -> anyhow::Result<Vec<Part>> {
    let key = parse_secret(key)?;
    let primary_sigs: Vec<&pgp::packet::Signature> = key
        .details
        .direct_signatures
        .iter()
        .chain(key.details.users.iter().flat_map(|u| u.signatures.iter()))
        .collect();
    let mut parts = Vec::new();
    parts.extend(part(&key.primary_key, &primary_sigs, true));
    for subkey in &key.secret_subkeys {
        let signatures: Vec<&pgp::packet::Signature> =
            subkey.signatures.iter().collect();
        parts.extend(part(&subkey.key, &signatures, false));
    }
    Ok(parts)
}

fn part(
    details: &impl pgp::types::KeyDetails,
    signatures: &[&pgp::packet::Signature],
    primary: bool,
) -> Option<Part> {
    let public = public_of(details.public_params())?;
    let fingerprint =
        <[u8; 20]>::try_from(details.fingerprint().as_bytes()).ok()?;
    // Without key flags, what the algorithm and the part's place suggest:
    // a signing primary key, an encryption subkey.
    let (sign, encrypt, authenticate) =
        usage(signatures).unwrap_or(match public {
            Public::Rsa { .. } => (primary, !primary, false),
            Public::Ed25519 { .. } => (true, false, false),
            Public::Cv25519 { .. } => (false, true, false),
        });
    Some(Part {
        keygrip: keygrip(&public),
        fingerprint,
        created: details.created_at().as_secs(),
        algorithm: match public {
            Public::Rsa { n, e } => Algorithm::Rsa {
                n: trimmed(&n).to_vec(),
                e: trimmed(&e).to_vec(),
            },
            Public::Ed25519 { q } => Algorithm::Ed25519 {
                point: q[1..].to_vec(),
            },
            Public::Cv25519 { q } => Algorithm::Cv25519 {
                point: q[1..].to_vec(),
            },
        },
        sign,
        encrypt,
        authenticate,
    })
}

/// The keygrips of the usable parts of an armored OpenPGP public key
/// (primary key first).
pub fn public_keygrips(armored: &str) -> anyhow::Result<Vec<[u8; 20]>> {
    use pgp::composed::Deserializable as _;
    use pgp::types::KeyDetails as _;
    let (key, _) = pgp::composed::SignedPublicKey::from_string(armored)
        .context("not an OpenPGP public key")?;
    Ok(std::iter::once(key.primary_key.public_params())
        .chain(key.public_subkeys.iter().map(|s| s.key.public_params()))
        .filter_map(public_of)
        .map(|public| keygrip(&public))
        .collect())
}

enum Public {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// Legacy EdDSA over Ed25519; `q` is `0x40 || 32 bytes`.
    Ed25519 {
        q: Vec<u8>,
    },
    /// Legacy ECDH over Curve25519; `q` is `0x40 || 32 bytes`.
    Cv25519 {
        q: Vec<u8>,
    },
}

/// A secret key part, found by keygrip.
enum SecretPart<'a> {
    Primary(&'a pgp::packet::SecretKey),
    Subkey(&'a pgp::packet::SecretSubkey),
}

impl SecretPart<'_> {
    /// Runs `work` with the unlocked secret parameters.
    fn unlock<T>(
        &self,
        pw: &pgp::types::Password,
        work: impl FnOnce(&pgp::types::PlainSecretParams) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let mut result = None;
        let mut work = Some(work);
        let mut run =
            |_: &pgp::types::PublicParams,
             plain: &pgp::types::PlainSecretParams| {
                if let Some(work) = work.take() {
                    result = Some(work(plain));
                }
                Ok(())
            };
        let unlocked = match self {
            Self::Primary(key) => key.unlock(pw, &mut run),
            Self::Subkey(key) => key.unlock(pw, &mut run),
        };
        unlocked
            .map_err(|_| anyhow::anyhow!("wrong passphrase"))?
            .map_err(|_| anyhow::anyhow!("wrong passphrase"))?;
        result.context("the key did not unlock")?
    }
}

/// Runs `work` with the part of `key` whose keygrip is `grip`.
fn with_part<T>(
    key: &[u8],
    grip: &[u8; 20],
    work: impl FnOnce(Public, SecretPart<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    use pgp::types::KeyDetails as _;
    let key = parse_secret(key)?;
    let matches = |params: &pgp::types::PublicParams| {
        public_of(params).filter(|public| keygrip(public) == *grip)
    };
    if let Some(public) = matches(key.primary_key.public_params()) {
        return work(public, SecretPart::Primary(&key.primary_key));
    }
    for subkey in &key.secret_subkeys {
        if let Some(public) = matches(subkey.key.public_params()) {
            return work(public, SecretPart::Subkey(&subkey.key));
        }
    }
    anyhow::bail!("no key with that keygrip")
}

fn password(passphrase: Option<&str>) -> pgp::types::Password {
    passphrase.map_or_else(pgp::types::Password::empty, Into::into)
}

/// Signs `data` with the part `grip` of `key`, as an OpenPGP card does.
///
/// This is PSO:COMPUTE DIGITAL SIGNATURE and INTERNAL AUTHENTICATE: for RSA
/// `data` is a `DigestInfo`, padded with PKCS#1 v1.5 and answered with a
/// signature as long as the modulus; for Ed25519 it is the message,
/// answered with `r || s`.
pub fn sign(
    key: &[u8],
    passphrase: Option<&str>,
    grip: &[u8; 20],
    data: &[u8],
) -> anyhow::Result<Vec<u8>> {
    with_part(key, grip, |public, part| {
        part.unlock(&password(passphrase), |plain| {
            use pgp::types::PlainSecretParams;
            match (&public, plain) {
                (Public::Rsa { e, .. }, PlainSecretParams::RSA(secret)) => {
                    let rsa = rsa_secret(secret, e)?;
                    rsa.sign(rsa::Pkcs1v15Sign::new_unprefixed(), data)
                        .map_err(|_| anyhow::anyhow!("signing failed"))
                }
                (
                    Public::Ed25519 { .. },
                    PlainSecretParams::EdDSALegacy(
                        pgp::crypto::eddsa_legacy::SecretKey::Ed25519(secret),
                    ),
                ) => {
                    use ed25519_dalek::Signer as _;
                    let seed = zeroize::Zeroizing::new(*secret.as_bytes());
                    let signing =
                        ed25519_dalek::SigningKey::from_bytes(&seed);
                    Ok(signing.sign(data).to_bytes().to_vec())
                }
                _ => anyhow::bail!("this key cannot sign"),
            }
        })
    })
}

/// Decrypts `data` with the part `grip` of `key`, as an OpenPGP card does.
///
/// This is PSO:DECIPHER: for RSA `data` is the ciphertext, answered with
/// the session key block without its PKCS#1 padding; for Curve25519 it is
/// the sender's 32-byte ephemeral point, answered with the 32-byte shared
/// secret.
pub fn decipher(
    key: &[u8],
    passphrase: Option<&str>,
    grip: &[u8; 20],
    data: &[u8],
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    with_part(key, grip, |public, part| {
        part.unlock(&password(passphrase), |plain| {
            use pgp::types::PlainSecretParams;
            match (&public, plain) {
                (Public::Rsa { n, e }, PlainSecretParams::RSA(secret)) => {
                    let rsa = rsa_secret(secret, e)?;
                    let data = trimmed(data);
                    let size = trimmed(n).len();
                    let mut c = vec![0; size.saturating_sub(data.len())];
                    c.extend_from_slice(data);
                    Ok(zeroize::Zeroizing::new(
                        rsa.decrypt(rsa::Pkcs1v15Encrypt, &c).map_err(
                            |_| anyhow::anyhow!("decryption failed"),
                        )?,
                    ))
                }
                (
                    Public::Cv25519 { .. },
                    PlainSecretParams::ECDH(
                        pgp::crypto::ecdh::SecretKey::Curve25519Legacy(
                            secret,
                        ),
                    ),
                ) => {
                    let u: [u8; 32] = data
                        .try_into()
                        .context("unsupported ephemeral key")?;
                    Ok(zeroize::Zeroizing::new(
                        x25519_dalek::x25519(*secret.as_bytes(), u).to_vec(),
                    ))
                }
                _ => anyhow::bail!("this key cannot decrypt"),
            }
        })
    })
}

fn rsa_secret(
    secret: &pgp::crypto::rsa::SecretKey,
    e: &[u8],
) -> anyhow::Result<rsa::PrivateKey> {
    let (_, p, q, _) =
        secret.to_bytes().map_err(|e| anyhow::anyhow!("{e}"))?;
    let p = zeroize::Zeroizing::new(p);
    let q = zeroize::Zeroizing::new(q);
    let bits = u32::try_from(p.len().max(q.len()).max(e.len()) * 8)?;
    let parse = |bytes: &[u8]| {
        rsa::BoxedUint::from_be_slice(bytes, bits)
            .map_err(|_| anyhow::anyhow!("invalid RSA parameter"))
    };
    rsa::PrivateKey::from_p_q(parse(&p)?, parse(&q)?, parse(e)?)
        .map_err(|_| anyhow::anyhow!("invalid RSA key"))
}

/// The public part of a key rbw supports.
fn public_of(params: &pgp::types::PublicParams) -> Option<Public> {
    use pgp::types::PublicParams;
    let mpis = serialized_mpis(params)?;
    match (params, mpis.as_slice()) {
        (PublicParams::RSA(_), [n, e, ..]) => Some(Public::Rsa {
            n: n.clone(),
            e: e.clone(),
        }),
        (PublicParams::EdDSALegacy(_), [q, ..])
            if oid_of(params)? == ED25519_OID
                && q.len() == 33
                && q[0] == 0x40 =>
        {
            Some(Public::Ed25519 { q: q.clone() })
        }
        (PublicParams::ECDH(_), [q, ..])
            if oid_of(params)? == CV25519_OID
                && q.len() == 33
                && q[0] == 0x40 =>
        {
            Some(Public::Cv25519 { q: q.clone() })
        }
        _ => None,
    }
}

/// The curve OID of serialized ECC public parameters.
fn oid_of(public: &pgp::types::PublicParams) -> Option<Vec<u8>> {
    use pgp::ser::Serialize as _;
    let bytes = public.to_bytes().ok()?;
    let len = usize::from(*bytes.first()?);
    bytes.get(1..=len).map(<[u8]>::to_vec)
}

/// The MPIs of serialized public parameters, after the curve OID of an
/// ECC key: `n`, `e` for RSA, `q` for ECC.
fn serialized_mpis(
    public: &pgp::types::PublicParams,
) -> Option<Vec<Vec<u8>>> {
    use pgp::ser::Serialize as _;
    use pgp::types::PublicParams;
    let bytes = public.to_bytes().ok()?;
    let ecc = match public {
        PublicParams::RSA(_) => false,
        PublicParams::EdDSALegacy(_) | PublicParams::ECDH(_) => true,
        _ => return None,
    };
    let mut rest = if ecc {
        let len = usize::from(*bytes.first()?);
        bytes.get(1 + len..)?
    } else {
        &bytes[..]
    };
    let mut mpis = Vec::new();
    while rest.len() >= 2 {
        let bits = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let len = bits.div_ceil(8);
        let Some(value) = rest.get(2..2 + len) else {
            break;
        };
        mpis.push(value.to_vec());
        rest = &rest[2 + len..];
        if ecc {
            break;
        }
    }
    Some(mpis)
}

/// An unsigned big-endian integer without its leading zero bytes.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .filter_map(|i| {
            u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()
        })
        .collect()
}

/// libgcrypt's keygrip: the SHA-1 of the RSA modulus (as gpg writes it, with
/// a leading zero byte when its top bit is set), or of an ECC key's curve
/// parameters `p a b g n` and its point `q`, each as `(1:<name><len>:<value>)`.
// The curve parameters keep libgcrypt's one-letter names.
#[allow(clippy::many_single_char_names)]
fn keygrip(public: &Public) -> [u8; 20] {
    let mut hash = sha1::Sha1::new();
    match public {
        Public::Rsa { n, .. } => {
            let n = trimmed(n);
            if n.first().is_some_and(|b| b & 0x80 != 0) {
                hash.update([0]);
            }
            hash.update(n);
        }
        Public::Ed25519 { q } | Public::Cv25519 { q } => {
            let ed = matches!(public, Public::Ed25519 { .. });
            let p = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED";
            let n = "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED";
            let (a, b, gx, gy) = if ed {
                (
                    "01",
                    "2DFC9311D490018C7338BF8688861767FF8FF5B2BEBE27548A14B235ECA6874A",
                    "216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A",
                    "6666666666666666666666666666666666666666666666666666666666666658",
                )
            } else {
                (
                    "01DB41",
                    "01",
                    "0000000000000000000000000000000000000000000000000000000000000009",
                    "20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9",
                )
            };
            let g = hex_bytes(&format!("04{gx}{gy}"));
            for (name, value) in [
                ('p', hex_bytes(p)),
                ('a', hex_bytes(a)),
                ('b', hex_bytes(b)),
                ('g', g),
                ('n', hex_bytes(n)),
                // Without the 0x40 prefix of the point.
                ('q', q[1..].to_vec()),
            ] {
                hash.update(format!("(1:{name}{}:", value.len()));
                hash.update(&value);
                hash.update(")");
            }
        }
    }
    hash.finalize().into()
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02X}");
        out
    })
}

/// A public key for gpg's keyring (see [`import_public_keys`]).
pub struct PublicKey {
    pub armored: String,
    pub fingerprint: String,
}

/// Imports `keys` into gpg's keyring (of `home`, or gpg's default home),
/// trusted ultimately, like the keys gpg made itself.
pub fn import_public_keys(
    home: Option<&std::path::Path>,
    keys: &[PublicKey],
) -> anyhow::Result<()> {
    use std::io::Write as _;
    let gpg = |args: &[&str], input: &[u8]| -> anyhow::Result<()> {
        let mut command = std::process::Command::new("gpg");
        if let Some(home) = home {
            command.arg("--homedir").arg(home);
        }
        let mut child = command
            .args(["--batch", "--quiet"])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context("could not run gpg; is GnuPG installed?")?;
        child
            .stdin
            .take()
            .context("gpg has no stdin")?
            .write_all(input)?;
        let output = child.wait_with_output()?;
        anyhow::ensure!(
            output.status.success(),
            "gpg {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    };
    for key in keys {
        gpg(&["--import"], key.armored.as_bytes())?;
    }
    if !keys.is_empty() {
        let trust: String = keys
            .iter()
            .flat_map(|key| [key.fingerprint.as_str(), ":6:\n"])
            .collect();
        gpg(&["--import-ownertrust"], trust.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys made with gpg 2.4, and the keygrips gpg listed for
    // them (`gpg --with-keygrip`).
    #[test]
    fn keygrips_match_gpg() {
        for (key, grips) in [
            (
                include_str!("../tests/fixtures/gpg/ed.pub.asc"),
                include_str!("../tests/fixtures/gpg/ed.grips"),
            ),
            (
                include_str!("../tests/fixtures/gpg/rsa.pub.asc"),
                include_str!("../tests/fixtures/gpg/rsa.grips"),
            ),
        ] {
            let ours: Vec<String> = public_keygrips(key)
                .unwrap()
                .iter()
                .map(|grip| hex(grip))
                .collect();
            let theirs: Vec<&str> = grips.lines().collect();
            assert_eq!(ours, theirs);
        }
    }
}
