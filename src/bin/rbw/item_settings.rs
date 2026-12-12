//! Settings of rbw for one item, kept as custom fields on it: they sync with
//! the item and can be set wherever a field can (the browser extension's
//! editor, Bitwarden's web vault, `rbw edit`).
//!
//! A field's name is `dev.pschmitt.rbw.<area>.<setting>`, the setting in
//! camelCase like rbw's configuration keys; it is on when its value is
//! `true` (a boolean field, or text). Other names under the prefix are left
//! alone, so a newer rbw's settings survive an older one.
//!
//! Each field rbw honours can be switched off in the config (`features.*`,
//! see [`features`]).

/// A passkey of this item is used (or one made in it) without asking for
/// the master password, also when the site requires user verification:
/// `browser.passkeyAssumeVerified` and `passkeyRemoteSkipPassword` for this
/// item alone.
pub const PASSKEY_SKIP_PASSWORD: &str =
    "dev.pschmitt.rbw.passkey.skipPassword";

/// The `features` block of rbw's config. Read again after a few seconds,
/// so the browser's native host (which runs as long as the browser) sees a
/// change without reading the file for every item.
pub fn features() -> rbw::config::FeaturesConfig {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static CACHE: Mutex<Option<(Instant, rbw::config::FeaturesConfig)>> =
        Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((read, features)) = cache.as_ref() {
        if read.elapsed() < Duration::from_secs(5) {
            return features.clone();
        }
    }
    let features = rbw::config::Config::load()
        .map(|config| config.features)
        .unwrap_or_default();
    *cache = Some((Instant::now(), features.clone()));
    features
}

/// Whether rbw honours the item setting `name` at all.
pub fn honoured(features: &rbw::config::FeaturesConfig, name: &str) -> bool {
    match name {
        PASSKEY_SKIP_PASSWORD => features.passkey_skip_password_field,
        _ => true,
    }
}

/// Whether `name` is on among the fields, given as name and value.
pub fn on<'a>(
    fields: impl IntoIterator<Item = (Option<&'a str>, Option<&'a str>)>,
    name: &str,
) -> bool {
    fields.into_iter().any(|(field, value)| {
        field.map(str::trim) == Some(name)
            && value.is_some_and(|value| {
                value.trim().eq_ignore_ascii_case("true")
            })
    })
}

/// Whether `name` is on for `entry` (its fields are decrypted here; one
/// that cannot be counts as off), and honoured (`features.*`).
pub fn entry_on(entry: &rbw::db::Entry, name: &str) -> bool {
    if !honoured(&features(), name) {
        return false;
    }
    let decrypt = |value: &Option<String>| {
        value.as_deref().and_then(|value| {
            crate::actions::decrypt(
                value,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .ok()
        })
    };
    let fields: Vec<(Option<String>, Option<String>)> = entry
        .fields
        .iter()
        .map(|field| (decrypt(&field.name), decrypt(&field.value)))
        .collect();
    on(
        fields
            .iter()
            .map(|(name, value)| (name.as_deref(), value.as_deref())),
        name,
    )
}

#[cfg(test)]
mod tests {
    use super::{honoured, on, PASSKEY_SKIP_PASSWORD};

    #[test]
    fn a_setting_is_on_only_when_true() {
        let name = PASSKEY_SKIP_PASSWORD;
        assert!(name.starts_with("dev.pschmitt.rbw."));
        assert!(on([(Some(name), Some("true"))], name));
        assert!(on([(Some(name), Some(" TRUE "))], name));
        assert!(!on([(Some(name), Some("false"))], name));
        assert!(!on([(Some(name), None)], name));
        assert!(!on([(Some("other"), Some("true"))], name));
        assert!(!on(std::iter::empty(), name));
    }

    #[test]
    fn a_setting_can_be_switched_off() {
        let mut features = rbw::config::FeaturesConfig::default();
        assert!(honoured(&features, PASSKEY_SKIP_PASSWORD));
        features.passkey_skip_password_field = false;
        assert!(!honoured(&features, PASSKEY_SKIP_PASSWORD));
    }
}
