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

/// Whether the ssh agent offers this SSH key: `true` always, `false` never;
/// once any key says `true`, only those are offered.
pub const SSH_AGENT_PRESENT: &str = rbw::config::SSH_AGENT_PRESENT_FIELD;

/// A setting rbw knows, for the shorthand (`rbw edit --setting`, the TUI's
/// settings popup, `rbw show`).
pub struct Setting {
    /// The short name: the field's name without the prefix.
    pub key: &'static str,
    /// The custom field it is kept in.
    pub field: &'static str,
    /// What it does, for the UIs.
    pub label: &'static str,
    /// `false` means something else than no field (the field is written
    /// as `false`, and `default` removes it); else off removes it.
    pub tri_state: bool,
}

/// Every setting rbw knows. A new one goes here, with its switch in
/// [`honoured`] and its values in [`SETTING_VALUES`].
pub const SETTINGS: &[Setting] = &[
    Setting {
        key: "passkey.skipPassword",
        field: PASSKEY_SKIP_PASSWORD,
        label: "No master password for passkeys",
        tri_state: false,
    },
    Setting {
        key: "sshAgent.present",
        field: SSH_AGENT_PRESENT,
        label: "Offered by rbw's SSH agent",
        tri_state: true,
    },
];

/// What `rbw edit --setting` takes, for shell completion.
pub const SETTING_VALUES: &[&str] = &[
    "passkey.skipPassword=on",
    "passkey.skipPassword=off",
    "sshAgent.present=on",
    "sshAgent.present=off",
    "sshAgent.present=default",
];

/// `NAME=on|off|default` (`true`/`false` too, and the full field name) as
/// the setting and the field's new value: `Some(value)` to write, `None` to
/// remove the field (`default`, or off for a setting that is not
/// tri-state).
pub fn parse_setting(
    arg: &str,
) -> anyhow::Result<(&'static Setting, Option<bool>)> {
    let (name, value) = arg.split_once('=').ok_or_else(|| {
        anyhow::anyhow!("--setting takes NAME=on or NAME=off")
    })?;
    let name = name.trim();
    let setting = SETTINGS
        .iter()
        .find(|setting| setting.key == name || setting.field == name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown setting {name}; known: {}",
                SETTINGS
                    .iter()
                    .map(|setting| setting.key)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let value = match value.trim() {
        "on" | "true" => Some(true),
        "off" | "false" => setting.tri_state.then_some(false),
        "default" => None,
        other => anyhow::bail!("{name}: {other} is not on, off or default"),
    };
    Ok((setting, value))
}

/// The setting kept in the custom field `name`, if rbw honours it
/// (`features.*`): the UIs show it as a setting, not as a field.
pub fn setting_of(
    features: &rbw::config::FeaturesConfig,
    name: &str,
) -> Option<&'static Setting> {
    SETTINGS
        .iter()
        .find(|setting| setting.field == name.trim())
        .filter(|setting| honoured(features, setting.field))
}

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
        SSH_AGENT_PRESENT => features.ssh_agent_present_field,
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
            && value.is_some_and(|value| value.trim() == "true")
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
    use super::{
        honoured, on, parse_setting, setting_of, PASSKEY_SKIP_PASSWORD,
        SETTINGS, SETTING_VALUES,
    };

    #[test]
    fn a_setting_is_on_only_when_true() {
        let name = PASSKEY_SKIP_PASSWORD;
        assert!(name.starts_with("dev.pschmitt.rbw."));
        assert!(on([(Some(name), Some("true"))], name));
        assert!(on([(Some(name), Some(" true "))], name));
        // Only `true` counts: no other spelling.
        for loose in ["TRUE", "True", "yes", "1", "on"] {
            assert!(!on([(Some(name), Some(loose))], name));
        }
        assert!(!on([(Some(name), Some("false"))], name));
        assert!(!on([(Some(name), None)], name));
        assert!(!on([(Some("other"), Some("true"))], name));
        assert!(!on(std::iter::empty(), name));
    }

    #[test]
    fn every_setting_completes_and_parses() {
        let mut values = Vec::new();
        for setting in SETTINGS {
            assert!(setting.field.ends_with(setting.key));
            assert!(setting.field.starts_with("dev.pschmitt.rbw."));
            values.push(format!("{}=on", setting.key));
            values.push(format!("{}=off", setting.key));
            if setting.tri_state {
                values.push(format!("{}=default", setting.key));
            }
        }
        assert_eq!(values, SETTING_VALUES);
        for value in SETTING_VALUES {
            parse_setting(value).unwrap();
        }
        let (setting, value) =
            parse_setting(&format!("{PASSKEY_SKIP_PASSWORD}=true")).unwrap();
        assert_eq!(setting.field, PASSKEY_SKIP_PASSWORD);
        assert_eq!(value, Some(true));
        // Off removes a plain setting, but is written for a tri-state one.
        assert_eq!(
            parse_setting("passkey.skipPassword=off").unwrap().1,
            None
        );
        assert_eq!(
            parse_setting("sshAgent.present=off").unwrap().1,
            Some(false)
        );
        assert_eq!(
            parse_setting("sshAgent.present=default").unwrap().1,
            None
        );
        assert!(parse_setting("passkey.skipPassword").is_err());
        assert!(parse_setting("nope=on").is_err());
        assert!(parse_setting("passkey.skipPassword=maybe").is_err());
    }

    #[test]
    fn a_switched_off_setting_is_a_plain_field() {
        let mut features = rbw::config::FeaturesConfig::default();
        assert!(setting_of(&features, PASSKEY_SKIP_PASSWORD).is_some());
        features.passkey_skip_password_field = false;
        assert!(setting_of(&features, PASSKEY_SKIP_PASSWORD).is_none());
        assert!(setting_of(&features, "other").is_none());
    }

    #[test]
    fn a_setting_can_be_switched_off() {
        let mut features = rbw::config::FeaturesConfig::default();
        assert!(honoured(&features, PASSKEY_SKIP_PASSWORD));
        features.passkey_skip_password_field = false;
        assert!(!honoured(&features, PASSKEY_SKIP_PASSWORD));
    }
}
