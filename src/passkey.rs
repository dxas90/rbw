//! Shared `WebAuthn` assertion primitives for rbw clients and the agent.

use anyhow::Context as _;
use base64::Engine as _;
use serde_json::json;

pub fn decode(value: &str) -> anyhow::Result<Vec<u8>> {
    let mut normalized = zeroize::Zeroizing::new(String::with_capacity(
        value.len().saturating_add(3),
    ));
    normalized.extend(value.chars().map(|character| match character {
        '-' => '+',
        '_' => '/',
        other => other,
    }));
    let padding = (4 - normalized.len() % 4) % 4;
    normalized.extend(std::iter::repeat_n('=', padding));
    let mut bytes =
        zeroize::Zeroizing::new(vec![0; normalized.len() / 4 * 3]);
    let len = base64::engine::general_purpose::STANDARD
        .decode_slice(normalized.as_bytes(), &mut bytes)
        .context("invalid passkey encoding")?;
    bytes.truncate(len);
    Ok(std::mem::take(&mut *bytes))
}

pub fn credential_id_bytes(value: &str) -> anyhow::Result<Vec<u8>> {
    uuid::Uuid::parse_str(value).map_or_else(
        |_| decode(value.strip_prefix("b64.").unwrap_or(value)),
        |id| Ok(id.as_bytes().to_vec()),
    )
}

pub fn next_counter(current: u32) -> anyhow::Result<u32> {
    current.checked_add(1).context("passkey counter exhausted")
}

/// The page's origin, if it may use a passkey of `rp` (its host is the relying
/// party or a subdomain of it; https, or http on localhost).
pub fn checked_origin(origin: &str, rp: &str) -> anyhow::Result<String> {
    let page = url::Url::parse(origin)
        .map_err(|_| anyhow::anyhow!("invalid --origin"))?;
    let host = page.host_str().context("--origin has no host")?;
    anyhow::ensure!(
        page.scheme() == "https"
            || (page.scheme() == "http" && host == "localhost"),
        "passkeys need an https origin"
    );
    anyhow::ensure!(
        host == rp || host.ends_with(&format!(".{rp}")),
        "{host} may not use a passkey for {rp}"
    );
    Ok(page.origin().ascii_serialization())
}

/// `clientDataJSON`, `authenticatorData` and the DER signature over both, as a
/// passkey provider produces them for a `get()` request.
pub fn sign_assertion_with_verification(
    key: &p256::ecdsa::SigningKey,
    rp: &str,
    origin: &str,
    challenge: &str,
    counter: u32,
    verified: bool,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    use sha2::Digest as _;
    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    }))?;
    let client_data_hash: [u8; 32] =
        sha2::Sha256::digest(&client_data).into();
    let (auth_data, signature) =
        sign_client_data_hash(key, rp, &client_data_hash, counter, verified);
    Ok((client_data, auth_data, signature))
}

/// Sign a browser-provided client data hash for a CTAP assertion.
pub fn sign_client_data_hash(
    key: &p256::ecdsa::SigningKey,
    rp: &str,
    client_data_hash: &[u8; 32],
    counter: u32,
    verified: bool,
) -> (Vec<u8>, Vec<u8>) {
    use p256::ecdsa::signature::Signer as _;
    use sha2::Digest as _;
    // Flags: user present, user verified, backup eligible, backed up (synced).
    let mut auth_data = sha2::Sha256::digest(rp.as_bytes()).to_vec();
    auth_data.push(0x01 | 0x08 | 0x10 | if verified { 0x04 } else { 0 });
    auth_data.extend_from_slice(&counter.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(client_data_hash);
    let signature: p256::ecdsa::Signature = key.sign(&signed);
    (auth_data, signature.to_der().as_bytes().to_vec())
}

/// The `WebAuthn` PRF of a credential whose secret is `secret`.
///
/// `HMAC-SHA256(secret, salt)`, the salt being
/// `SHA-256("WebAuthn PRF" || 0x00 || input)` (`WebAuthn` L3 §10.1.4).
/// Keyguard stores such secrets (32 random bytes) per credential.
pub fn prf_evaluate(secret: &[u8], input: &[u8]) -> [u8; 32] {
    use hmac::{KeyInit as _, Mac as _};
    use sha2::Digest as _;
    let mut salt = sha2::Sha256::new();
    salt.update(b"WebAuthn PRF\0");
    salt.update(input);
    let salt = salt.finalize();
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret)
        .expect("HMAC takes a key of any length");
    mac.update(&salt);
    mac.finalize().into_bytes().into()
}

/// The `prf` client extension results of an assertion or a registration.
///
/// `extension` is the page's `extensions.prf` (base64url values, as the
/// browser extension sends them), `credential` the base64url id of the
/// credential used. `evalByCredential` wins over `eval`. `None` when the
/// page asked for nothing to evaluate.
pub fn prf_results(
    secret: &[u8],
    extension: &serde_json::Value,
    credential: &str,
) -> anyhow::Result<Option<serde_json::Value>> {
    let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let values = extension["evalByCredential"]
        .as_object()
        .and_then(|by| {
            by.iter()
                .find(|(id, _)| id.trim_end_matches('=') == credential)
                .map(|(_, values)| values)
        })
        .or_else(|| extension.get("eval"))
        .filter(|values| values.is_object());
    let Some(values) = values else {
        return Ok(None);
    };
    let input = |name: &str| -> anyhow::Result<Option<Vec<u8>>> {
        values[name]
            .as_str()
            .map(|value| decode(value.strip_prefix("b64.").unwrap_or(value)))
            .transpose()
    };
    let first =
        input("first")?.context("the PRF input has no first value")?;
    let mut results = serde_json::Map::new();
    results.insert(
        "first".into(),
        b64url.encode(prf_evaluate(secret, &first)).into(),
    );
    if let Some(second) = input("second")? {
        results.insert(
            "second".into(),
            b64url.encode(prf_evaluate(secret, &second)).into(),
        );
    }
    Ok(Some(serde_json::Value::Object(results)))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier as _;
    use sha2::Digest as _;

    #[test]
    fn client_data_hash_assertion_signs_the_supplied_hash() {
        let key = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let hash = [42; 32];
        let (auth_data, signature) =
            super::sign_client_data_hash(&key, "example.com", &hash, 7, true);
        assert_eq!(
            &auth_data[..32],
            &sha2::Sha256::digest(b"example.com")[..]
        );
        assert_eq!(auth_data[32], 0x1d);
        assert_eq!(&auth_data[33..], &7_u32.to_be_bytes());
        let signature = p256::ecdsa::Signature::from_der(&signature).unwrap();
        let mut signed = auth_data;
        signed.extend_from_slice(&hash);
        assert!(key.verifying_key().verify(&signed, &signature).is_ok());
        *signed.last_mut().unwrap() ^= 1;
        assert!(key.verifying_key().verify(&signed, &signature).is_err());
    }

    #[test]
    fn prf_uses_the_webauthn_salt_and_prefers_per_credential_inputs() {
        use base64::Engine as _;
        use hmac::{KeyInit as _, Mac as _};
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let secret = [7_u8; 32];
        let mut salt = sha2::Sha256::new();
        salt.update(b"WebAuthn PRF");
        salt.update([0]);
        salt.update(b"one");
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
        mac.update(&salt.finalize());
        let expected: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(super::prf_evaluate(&secret, b"one"), expected);

        let one = b64.encode(b"one");
        let two = b64.encode(b"two");
        let extension = serde_json::json!({
            "eval": {"first": one},
            "evalByCredential": {"AAEC": {"first": two, "second": one}},
        });
        let mine = super::prf_results(&secret, &extension, "AAEC")
            .unwrap()
            .unwrap();
        assert_eq!(
            mine["first"],
            b64.encode(super::prf_evaluate(&secret, b"two"))
        );
        assert_eq!(mine["second"], b64.encode(expected));
        let other = super::prf_results(&secret, &extension, "other")
            .unwrap()
            .unwrap();
        assert_eq!(other["first"], b64.encode(expected));
        assert!(other.get("second").is_none());
        assert!(super::prf_results(&secret, &serde_json::json!({}), "x")
            .unwrap()
            .is_none());
    }
}
