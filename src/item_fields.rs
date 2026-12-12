//! Data rbw keeps in an item's custom fields because Bitwarden has no place
//! for it: tags, an icon, an SSH key's certificate and bookmarks, the PRF
//! secrets of passkeys, a GPG key and an environment.
//!
//! Each kind has two names: rbw's own (`dev.pschmitt.rbw.…`) and
//! Keyguard's, which stores the same data the same way. rbw reads its own
//! first and falls back to Keyguard's; it writes its own, and Keyguard's too
//! when the item already has them, so Keyguard keeps seeing changes. Each
//! kind is read only on the item types that may carry it, so a field of the
//! same name on another item stays one of the user's fields.
//!
//! A value longer than one field holds (Bitwarden refuses values that
//! encrypt to more than 5,000 characters) is split, as Keyguard does, into
//! `<name>.v1.part.N` fields and a `<name>.v1.sha256` field with the
//! SHA-256 of the whole value. A group that does not decode (a part
//! missing, a wrong hash) is not data: its fields stay plain fields.

use sha2::Digest as _;

use crate::api::FieldType;

/// The prefix of rbw's own fields.
pub const PREFIX: &str = "dev.pschmitt.rbw.";

pub const TAG: &str = "dev.pschmitt.rbw.tag";
pub const KEYGUARD_TAG: &str = "Tag";
pub const ICON: &str = "dev.pschmitt.rbw.icon";
pub const KEYGUARD_ICON: &str = "Custom Icon Name";
pub const SSH_CERTIFICATE: &str = "dev.pschmitt.rbw.ssh.certificate";
pub const KEYGUARD_SSH_CERTIFICATE: &str = "keyguard.ssh.certificate";
/// rbw's bookmarks are `dev.pschmitt.rbw.ssh.bookmark.<label>`; Keyguard's
/// are any text field with an `ssh://` value, named by their label.
pub const SSH_BOOKMARK_PREFIX: &str = "dev.pschmitt.rbw.ssh.bookmark.";
pub const PASSKEY_PRF: &str = "dev.pschmitt.rbw.passkey.prf";
pub const KEYGUARD_PASSKEY_PRF: &str = "keyguard.passkeys";
pub const GPG_PRIVATE_KEY: &str = "dev.pschmitt.rbw.gpg.privateKey";
pub const GPG_PUBLIC_KEY: &str = "dev.pschmitt.rbw.gpg.publicKey";
pub const GPG_FINGERPRINT: &str = "dev.pschmitt.rbw.gpg.fingerprint";
pub const KEYGUARD_GPG_PRIVATE_KEY: &str = "keyguard.gpg.private_key.armored";
pub const KEYGUARD_GPG_PUBLIC_KEY: &str = "keyguard.gpg.public_key.armored";
pub const KEYGUARD_GPG_FINGERPRINT: &str = "keyguard.gpg.fingerprint";
pub const ENVIRONMENT: &str = "dev.pschmitt.rbw.environment";
pub const KEYGUARD_ENVIRONMENT: &str = "keyguard.environment";

/// The most UTF-8 bytes of one part: under Bitwarden's encryption 3,500
/// bytes become 4,744 characters, below the server's 5,000 (Keyguard's
/// limit too).
pub const CHUNK_MAX_BYTES: usize = 3_500;

/// The kinds of data, for the switches (`features.*` and
/// `features.keyguardCompat.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Tags,
    Icon,
    SshCertificate,
    SshBookmarks,
    PasskeyPrf,
    GpgKey,
    Environment,
}

impl Kind {
    pub const ALL: [Self; 7] = [
        Self::Tags,
        Self::Icon,
        Self::SshCertificate,
        Self::SshBookmarks,
        Self::PasskeyPrf,
        Self::GpgKey,
        Self::Environment,
    ];

    /// Its key under `features` and `features.keyguardCompat`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Tags => "tags",
            Self::Icon => "icon",
            Self::SshCertificate => "sshCertificate",
            Self::SshBookmarks => "sshBookmarks",
            Self::PasskeyPrf => "passkeyPrf",
            Self::GpgKey => "gpgKey",
            Self::Environment => "environment",
        }
    }

    /// Whether an item of `item` may carry it.
    pub fn applies_to(self, item: ItemType) -> bool {
        match self {
            Self::Tags | Self::Icon => true,
            Self::SshCertificate | Self::SshBookmarks => {
                item == ItemType::SshKey
            }
            Self::PasskeyPrf => item == ItemType::Login,
            Self::GpgKey | Self::Environment => item == ItemType::SecureNote,
        }
    }
}

/// The type of the item the fields belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemType {
    Login,
    Card,
    Identity,
    SecureNote,
    SshKey,
    Other,
}

/// Which names rbw reads and writes, from `features`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switches {
    ours: [bool; 7],
    keyguard: [bool; 7],
}

impl Default for Switches {
    fn default() -> Self {
        Self {
            ours: [true; 7],
            keyguard: [true; 7],
        }
    }
}

impl Switches {
    pub fn from_features(features: &crate::config::FeaturesConfig) -> Self {
        let mut switches = Self::default();
        for (index, kind) in Kind::ALL.into_iter().enumerate() {
            switches.ours[index] = features.item_field(kind);
            switches.keyguard[index] = switches.ours[index]
                && features.keyguard_compat.enabled
                && features.keyguard_compat.item_field(kind);
        }
        switches
    }

    fn index(kind: Kind) -> usize {
        Kind::ALL
            .iter()
            .position(|k| *k == kind)
            .unwrap_or_default()
    }

    /// Whether rbw honours `kind` at all (its own name).
    pub fn ours(&self, kind: Kind) -> bool {
        self.ours[Self::index(kind)]
    }

    /// Whether rbw also honours Keyguard's name for `kind`.
    pub fn keyguard(&self, kind: Kind) -> bool {
        self.keyguard[Self::index(kind)]
    }

    #[cfg(test)]
    #[must_use]
    pub fn without(mut self, kind: Kind, keyguard_only: bool) -> Self {
        let index = Self::index(kind);
        self.keyguard[index] = false;
        if !keyguard_only {
            self.ours[index] = false;
        }
        self
    }
}

/// A plain custom field, as the decoders read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub ty: FieldType,
}

impl Field {
    pub fn new(name: &str, value: &str, ty: FieldType) -> Self {
        Self {
            name: name.to_string(),
            value: value.to_string(),
            ty,
        }
    }
}

/// Where a value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Rbw,
    Keyguard,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Bookmark {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct GpgKey {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// The PRF secrets of one passkey, by credential id. The secrets are
/// base64url (without padding), as Keyguard writes them.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct PrfSecrets {
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_secret_without_uv: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PrfDocument {
    version: u32,
    #[serde(default)]
    credentials: Vec<PrfSecrets>,
}

/// Where a variable's value comes from.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VariableSource {
    /// Declared, but without a value.
    Unset,
    Literal {
        value: String,
    },
    /// The password, or a custom field by name, of another item of the
    /// same account, read whenever the environment is used.
    Reference {
        item: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        field: Option<String>,
    },
    /// A kind this rbw does not know: kept as it is.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Variable {
    pub name: String,
    pub source: VariableSource,
}

/// An environment: named variables, in Keyguard's document format
/// (`{"version":1,"variables":[{"name":…,"source":{"kind":…}}]}`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Environment {
    pub variables: Vec<Variable>,
    /// The document as stored, written back as it is unless it changes.
    #[serde(skip)]
    pub document: String,
}

impl Environment {
    /// Reads a document; `None` if it is not version 1.
    pub fn parse(document: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(document).ok()?;
        if value.get("version")?.as_u64()? != 1 {
            return None;
        }
        let variables = value
            .get("variables")?
            .as_array()?
            .iter()
            .map(|variable| {
                let name = variable.get("name")?.as_str()?.to_string();
                let source = variable.get("source");
                let kind = source
                    .and_then(|s| s.get("kind"))
                    .and_then(serde_json::Value::as_str);
                let text = |key: &str| {
                    source
                        .and_then(|s| s.get(key))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                };
                let source = match kind {
                    Some("unset") => VariableSource::Unset,
                    Some("literal") => text("value")
                        .map_or(VariableSource::Unsupported, |value| {
                            VariableSource::Literal { value }
                        }),
                    Some("cipherField") => {
                        match (
                            text("cipherId"),
                            text("field").as_deref(),
                            text("name"),
                        ) {
                            (Some(item), Some("password"), _) => {
                                VariableSource::Reference {
                                    item,
                                    field: None,
                                }
                            }
                            (Some(item), Some("custom"), Some(name))
                                if !name.trim().is_empty() =>
                            {
                                VariableSource::Reference {
                                    item,
                                    field: Some(name),
                                }
                            }
                            _ => VariableSource::Unsupported,
                        }
                    }
                    _ => VariableSource::Unsupported,
                };
                Some(Variable { name, source })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            variables,
            document: document.to_string(),
        })
    }

    /// The document of `variables`. An unsupported source cannot be
    /// written: edit the original document instead.
    pub fn document_of(variables: &[Variable]) -> Option<String> {
        let variables = variables
            .iter()
            .map(|variable| {
                let source = match &variable.source {
                    VariableSource::Unset => {
                        serde_json::json!({"kind": "unset"})
                    }
                    VariableSource::Literal { value } => {
                        serde_json::json!({"kind": "literal", "value": value})
                    }
                    VariableSource::Reference { item, field: None } => {
                        serde_json::json!({"kind": "cipherField", "cipherId": item, "field": "password"})
                    }
                    VariableSource::Reference {
                        item,
                        field: Some(name),
                    } => {
                        serde_json::json!({"kind": "cipherField", "cipherId": item, "field": "custom", "name": name})
                    }
                    VariableSource::Unsupported => return None,
                };
                Some(serde_json::json!({"name": variable.name, "source": source}))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(
            serde_json::json!({"version": 1, "variables": variables})
                .to_string(),
        )
    }
}

/// What an item's fields carry.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ItemData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_certificate: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ssh_bookmarks: Vec<Bookmark>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passkey_prf: Vec<PrfSecrets>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpg_key: Option<GpgKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    /// Where each kind that is set came from, by its `features` key.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sources: std::collections::BTreeMap<&'static str, Source>,
    /// The indexes of the fields that carry it all (rbw's and Keyguard's,
    /// also the ones the other name won over): the UIs show the data
    /// instead of these fields.
    #[serde(skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub fields: std::collections::BTreeSet<usize>,
}

impl ItemData {
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

fn sha256_hex(value: &str) -> String {
    sha2::Sha256::digest(value.as_bytes()).iter().fold(
        String::with_capacity(64),
        |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        },
    )
}

fn hash_name(base: &str) -> String {
    format!("{base}.v1.sha256")
}

fn part_prefix(base: &str) -> String {
    format!("{base}.v1.part.")
}

/// Whether `name` belongs to the group of `base` (the chunks, and the
/// single field unless the value is always chunked).
fn in_group(name: &str, base: &str, always_chunked: bool) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| rest.starts_with(".v1."))
        || (!always_chunked && name == base)
}

/// Splits `value` into parts of at most [`CHUNK_MAX_BYTES`] bytes, cut
/// only between characters, and adds the hash field.
pub fn chunked(base: &str, value: &str, ty: FieldType) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let mut end = rest.len().min(CHUNK_MAX_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        fields.push(Field::new(
            &format!("{}{}", part_prefix(base), fields.len() + 1),
            &rest[..end],
            ty,
        ));
        rest = &rest[end..];
    }
    fields.push(Field::new(&hash_name(base), &sha256_hex(value), ty));
    fields
}

/// `value` in one `base` field if it fits, else [`chunked`].
pub fn single_or_chunked(
    base: &str,
    value: &str,
    ty: FieldType,
) -> Vec<Field> {
    if value.len() <= CHUNK_MAX_BYTES {
        vec![Field::new(base, value, ty)]
    } else {
        chunked(base, value, ty)
    }
}

/// Reassembles the parts of `base` among `fields` (all of `ty`); `None`
/// if there are none, or they do not decode.
fn decode_chunks(
    base: &str,
    fields: &[(usize, &Field)],
    ty: FieldType,
) -> Option<(String, Vec<usize>)> {
    let hash_name = hash_name(base);
    let part_prefix = part_prefix(base);
    let mut hash = None;
    let mut parts = Vec::new();
    for (_, field) in fields {
        if field.name == hash_name {
            if hash.is_some() || field.ty != ty {
                return None;
            }
            hash = Some(field.value.as_str());
        } else {
            let number = field.name.strip_prefix(&part_prefix)?;
            let number: usize = number
                .parse()
                .ok()
                .filter(|n: &usize| *n > 0 && n.to_string() == number)?;
            if field.ty != ty
                || field.value.is_empty()
                || field.value.len() > CHUNK_MAX_BYTES
            {
                return None;
            }
            parts.push((number, field.value.as_str()));
        }
    }
    let hash = hash.filter(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })?;
    if parts.is_empty() {
        return None;
    }
    parts.sort_by_key(|(number, _)| *number);
    if parts
        .iter()
        .enumerate()
        .any(|(i, (number, _))| *number != i + 1)
    {
        return None;
    }
    let value: String = parts.iter().map(|(_, part)| *part).collect();
    (sha256_hex(&value) == hash)
        .then(|| (value, fields.iter().map(|(index, _)| *index).collect()))
}

/// The value of `base`: one field (of `ty`, or of `alt_ty`), or chunks
/// of `ty`. `None` if there is none or it does not decode (both forms at
/// once included).
fn decode_group(
    fields: &[Field],
    base: &str,
    ty: FieldType,
    alt_ty: Option<FieldType>,
    always_chunked: bool,
) -> Option<(String, Vec<usize>)> {
    let (single, chunks): (Vec<(usize, &Field)>, Vec<_>) = fields
        .iter()
        .enumerate()
        .filter(|(_, f)| in_group(&f.name, base, always_chunked))
        .partition(|(_, f)| f.name == base);
    match (single.as_slice(), chunks.is_empty()) {
        ([], false) => decode_chunks(base, &chunks, ty),
        ([(index, field)], true)
            if field.ty == ty || Some(field.ty) == alt_ty =>
        {
            Some((field.value.clone(), vec![*index]))
        }
        _ => None,
    }
}

/// Reads what `fields` of an item of `item` carry.
pub fn decode(
    fields: &[Field],
    item: ItemType,
    switches: Switches,
) -> ItemData {
    let mut data = ItemData::default();
    let on = |kind: Kind| kind.applies_to(item) && switches.ours(kind);
    let keyguard = |kind: Kind| on(kind) && switches.keyguard(kind);

    // Picks rbw's value over Keyguard's; both groups' fields are data.
    let pick = |data: &mut ItemData,
                kind: Kind,
                ours: Option<(String, Vec<usize>)>,
                theirs: Option<(String, Vec<usize>)>|
     -> Option<String> {
        if !on(kind) {
            return None;
        }
        let theirs = theirs.filter(|_| keyguard(kind));
        for (_, indexes) in ours.iter().chain(theirs.iter()) {
            data.fields.extend(indexes.iter().copied());
        }
        let (source, value) = match (ours, theirs) {
            (Some((value, _)), _) => (Source::Rbw, value),
            (None, Some((value, _))) => (Source::Keyguard, value),
            (None, None) => return None,
        };
        data.sources.insert(kind.key(), source);
        Some(value)
    };

    let text = FieldType::Text;
    let hidden = FieldType::Hidden;
    let icon = pick(
        &mut data,
        Kind::Icon,
        decode_group(fields, ICON, text, None, false),
        decode_group(fields, KEYGUARD_ICON, text, None, false),
    );
    data.icon = icon.filter(|icon| !icon.trim().is_empty());
    data.ssh_certificate = pick(
        &mut data,
        Kind::SshCertificate,
        decode_group(fields, SSH_CERTIFICATE, text, None, false),
        decode_group(fields, KEYGUARD_SSH_CERTIFICATE, text, None, false)
            .filter(|(value, _)| !value.trim().is_empty()),
    );
    let prf = |base| {
        decode_group(fields, base, hidden, None, false).filter(|(doc, _)| {
            serde_json::from_str::<PrfDocument>(doc)
                .is_ok_and(|doc| doc.version == 1)
        })
    };
    if let Some(document) = pick(
        &mut data,
        Kind::PasskeyPrf,
        prf(PASSKEY_PRF),
        prf(KEYGUARD_PASSKEY_PRF),
    ) {
        data.passkey_prf = serde_json::from_str::<PrfDocument>(&document)
            .map(|doc| doc.credentials)
            .unwrap_or_default();
    }
    let environment = |base| {
        decode_group(fields, base, hidden, None, true)
            .filter(|(doc, _)| Environment::parse(doc).is_some())
    };
    data.environment = pick(
        &mut data,
        Kind::Environment,
        environment(ENVIRONMENT),
        environment(KEYGUARD_ENVIRONMENT),
    )
    .and_then(|doc| Environment::parse(&doc));

    // A GPG key is three values; a group that half decodes is not one.
    let gpg = |private, public, fingerprint| {
        let part = |base, ty| -> Result<Option<(String, Vec<usize>)>, ()> {
            let present =
                fields.iter().any(|f| in_group(&f.name, base, false));
            if !present {
                return Ok(None);
            }
            decode_group(fields, base, ty, Some(text), false)
                .map(Some)
                .ok_or(())
        };
        let private = part(private, hidden).ok()?;
        let public = part(public, text).ok()?;
        let fingerprint = part(fingerprint, text).ok()?;
        let mut indexes = Vec::new();
        let mut take = |part: Option<(String, Vec<usize>)>| {
            part.and_then(|(value, i)| {
                indexes.extend(i);
                Some(value).filter(|v| !v.trim().is_empty())
            })
        };
        let key = GpgKey {
            private_key: take(private),
            public_key: take(public),
            fingerprint: take(fingerprint),
        };
        (key.private_key.is_some()
            || key.public_key.is_some()
            || key.fingerprint.is_some())
        .then(|| (serde_json::to_string(&key).unwrap_or_default(), indexes))
    };
    data.gpg_key = pick(
        &mut data,
        Kind::GpgKey,
        gpg(GPG_PRIVATE_KEY, GPG_PUBLIC_KEY, GPG_FINGERPRINT),
        gpg(
            KEYGUARD_GPG_PRIVATE_KEY,
            KEYGUARD_GPG_PUBLIC_KEY,
            KEYGUARD_GPG_FINGERPRINT,
        ),
    )
    .and_then(|json| {
        let value: serde_json::Value = serde_json::from_str(&json).ok()?;
        let text = |key: &str| value.get(key)?.as_str().map(str::to_string);
        Some(GpgKey {
            private_key: text("private_key"),
            public_key: text("public_key"),
            fingerprint: text("fingerprint"),
        })
    });

    // Several fields each: tags and bookmarks.
    let multi = |kind: Kind,
                 data: &mut ItemData,
                 ours: Vec<usize>,
                 theirs: Vec<usize>| {
        if !on(kind) {
            return Vec::new();
        }
        let theirs = if keyguard(kind) { theirs } else { Vec::new() };
        data.fields
            .extend(ours.iter().chain(theirs.iter()).copied());
        let (source, chosen) = if !ours.is_empty() {
            (Source::Rbw, ours)
        } else if !theirs.is_empty() {
            (Source::Keyguard, theirs)
        } else {
            return Vec::new();
        };
        data.sources.insert(kind.key(), source);
        chosen
    };
    let tag_fields = |name: &str| -> Vec<usize> {
        fields
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.name == name && f.ty == text && !f.value.trim().is_empty()
            })
            .map(|(i, _)| i)
            .collect()
    };
    let tags = multi(
        Kind::Tags,
        &mut data,
        tag_fields(TAG),
        tag_fields(KEYGUARD_TAG),
    );
    data.tags = tags
        .iter()
        .map(|&i| fields[i].value.trim().to_string())
        .collect();

    let is_bookmark = |f: &Field| {
        f.ty == text
            && f.value
                .trim()
                .get(..6)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("ssh://"))
    };
    let ours: Vec<usize> = fields
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.name.len() > SSH_BOOKMARK_PREFIX.len()
                && f.name.starts_with(SSH_BOOKMARK_PREFIX)
                && is_bookmark(f)
        })
        .map(|(i, _)| i)
        .collect();
    let theirs: Vec<usize> = fields
        .iter()
        .enumerate()
        .filter(|(_, f)| !f.name.starts_with(PREFIX) && is_bookmark(f))
        .map(|(i, _)| i)
        .collect();
    let bookmarks = multi(Kind::SshBookmarks, &mut data, ours, theirs);
    data.ssh_bookmarks = bookmarks
        .iter()
        .map(|&i| Bookmark {
            name: fields[i]
                .name
                .strip_prefix(SSH_BOOKMARK_PREFIX)
                .unwrap_or(&fields[i].name)
                .to_string(),
            url: fields[i].value.trim().to_string(),
        })
        .collect();
    data
}

/// A new value for one kind of item data; `None` or empty removes it.
#[derive(Debug, Clone, Copy)]
pub enum Value<'a> {
    Tags(&'a [String]),
    Icon(Option<&'a str>),
    SshCertificate(Option<&'a str>),
    SshBookmarks(&'a [Bookmark]),
    PasskeyPrf(&'a [PrfSecrets]),
    GpgKey(Option<&'a GpgKey>),
    /// An environment document (see [`Environment::document_of`]).
    Environment(Option<&'a str>),
}

impl Value<'_> {
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Tags(_) => Kind::Tags,
            Self::Icon(_) => Kind::Icon,
            Self::SshCertificate(_) => Kind::SshCertificate,
            Self::SshBookmarks(_) => Kind::SshBookmarks,
            Self::PasskeyPrf(_) => Kind::PasskeyPrf,
            Self::GpgKey(_) => Kind::GpgKey,
            Self::Environment(_) => Kind::Environment,
        }
    }
}

/// Whether `field` carries `kind` under rbw's name (`ours`) or Keyguard's.
fn carries(field: &Field, kind: Kind, ours: bool) -> bool {
    if field.ty == FieldType::Linked {
        return false;
    }
    let name = field.name.as_str();
    let group = |base: &str, always_chunked: bool| {
        in_group(name, base, always_chunked)
    };
    match (kind, ours) {
        (Kind::Tags, true) => name == TAG,
        (Kind::Tags, false) => {
            name == KEYGUARD_TAG && field.ty == FieldType::Text
        }
        (Kind::Icon, true) => group(ICON, false),
        (Kind::Icon, false) => group(KEYGUARD_ICON, false),
        (Kind::SshCertificate, true) => group(SSH_CERTIFICATE, false),
        (Kind::SshCertificate, false) => {
            group(KEYGUARD_SSH_CERTIFICATE, false)
        }
        (Kind::SshBookmarks, true) => name.starts_with(SSH_BOOKMARK_PREFIX),
        (Kind::SshBookmarks, false) => {
            !name.starts_with(PREFIX)
                && field.ty == FieldType::Text
                && field
                    .value
                    .trim()
                    .get(..6)
                    .is_some_and(|s| s.eq_ignore_ascii_case("ssh://"))
        }
        (Kind::PasskeyPrf, true) => group(PASSKEY_PRF, false),
        (Kind::PasskeyPrf, false) => group(KEYGUARD_PASSKEY_PRF, false),
        (Kind::GpgKey, true) => {
            group(GPG_PRIVATE_KEY, false)
                || group(GPG_PUBLIC_KEY, false)
                || name == GPG_FINGERPRINT
        }
        (Kind::GpgKey, false) => {
            group(KEYGUARD_GPG_PRIVATE_KEY, false)
                || group(KEYGUARD_GPG_PUBLIC_KEY, false)
                || name == KEYGUARD_GPG_FINGERPRINT
        }
        (Kind::Environment, true) => group(ENVIRONMENT, false),
        (Kind::Environment, false) => group(KEYGUARD_ENVIRONMENT, false),
    }
}

/// The fields of `value` under rbw's names (`ours`) or Keyguard's.
fn encode(value: Value<'_>, ours: bool) -> Vec<Field> {
    let text = FieldType::Text;
    let hidden = FieldType::Hidden;
    let name = |rbw: &str, keyguard: &str| {
        if ours { rbw } else { keyguard }.to_string()
    };
    match value {
        Value::Tags(tags) => tags
            .iter()
            .map(|tag| tag.trim())
            .filter(|tag| !tag.is_empty())
            .map(|tag| Field::new(&name(TAG, KEYGUARD_TAG), tag, text))
            .collect(),
        Value::Icon(icon) => icon
            .map(str::trim)
            .filter(|icon| !icon.is_empty())
            .map(|icon| {
                vec![Field::new(&name(ICON, KEYGUARD_ICON), icon, text)]
            })
            .unwrap_or_default(),
        Value::SshCertificate(certificate) => certificate
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(|c| {
                single_or_chunked(
                    &name(SSH_CERTIFICATE, KEYGUARD_SSH_CERTIFICATE),
                    c,
                    text,
                )
            })
            .unwrap_or_default(),
        Value::SshBookmarks(bookmarks) => bookmarks
            .iter()
            .map(|b| {
                let label = if ours {
                    format!("{SSH_BOOKMARK_PREFIX}{}", b.name)
                } else {
                    b.name.clone()
                };
                Field::new(&label, b.url.trim(), text)
            })
            .collect(),
        Value::PasskeyPrf(credentials) => {
            if credentials.is_empty() {
                return Vec::new();
            }
            let document = serde_json::json!({
                "version": 1,
                "credentials": credentials,
            })
            .to_string();
            single_or_chunked(
                &name(PASSKEY_PRF, KEYGUARD_PASSKEY_PRF),
                &document,
                hidden,
            )
        }
        Value::GpgKey(key) => {
            let Some(key) = key else { return Vec::new() };
            let mut fields = Vec::new();
            let mut add = |rbw,
                           keyguard,
                           value: &Option<String>,
                           ty,
                           split| {
                if let Some(value) =
                    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
                {
                    let base = name(rbw, keyguard);
                    if split {
                        fields.extend(single_or_chunked(&base, value, ty));
                    } else {
                        fields.push(Field::new(&base, value, ty));
                    }
                }
            };
            add(
                GPG_PRIVATE_KEY,
                KEYGUARD_GPG_PRIVATE_KEY,
                &key.private_key,
                hidden,
                true,
            );
            add(
                GPG_PUBLIC_KEY,
                KEYGUARD_GPG_PUBLIC_KEY,
                &key.public_key,
                text,
                true,
            );
            add(
                GPG_FINGERPRINT,
                KEYGUARD_GPG_FINGERPRINT,
                &key.fingerprint,
                text,
                false,
            );
            fields
        }
        Value::Environment(document) => document
            .map(|document| {
                chunked(
                    &name(ENVIRONMENT, KEYGUARD_ENVIRONMENT),
                    document,
                    hidden,
                )
            })
            .unwrap_or_default(),
    }
}

/// The fields of an item of `item` with `value` written.
///
/// rbw's fields of that kind are replaced, and Keyguard's too if the item
/// has any (and `switches` allow them), so Keyguard keeps seeing the
/// change. Other fields keep their order; the new ones go where the first
/// old one was, or at the end.
pub fn write(
    fields: &[Field],
    item: ItemType,
    switches: Switches,
    value: Value<'_>,
) -> anyhow::Result<Vec<Field>> {
    let kind = value.kind();
    anyhow::ensure!(
        kind.applies_to(item),
        "this item type cannot hold {}",
        kind.key()
    );
    anyhow::ensure!(
        switches.ours(kind),
        "features.{} is switched off",
        kind.key()
    );
    let keyguard = switches.keyguard(kind)
        && fields.iter().any(|field| carries(field, kind, false));
    let mut result = Vec::with_capacity(fields.len());
    let mut new = Some(
        encode(value, true)
            .into_iter()
            .chain(if keyguard {
                encode(value, false)
            } else {
                Vec::new()
            })
            .collect::<Vec<_>>(),
    );
    for field in fields {
        let old = carries(field, kind, true)
            || (keyguard && carries(field, kind, false));
        if old {
            if let Some(new) = new.take() {
                result.extend(new);
            }
        } else {
            result.push(field.clone());
        }
    }
    if let Some(new) = new {
        result.extend(new);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_ours_and_keyguards_only_where_present() {
        let tags = ["a".to_string(), " b ".to_string()];
        let fields = vec![text("x", "1")];
        let written = write(
            &fields,
            ItemType::Login,
            Switches::default(),
            Value::Tags(&tags),
        )
        .unwrap();
        assert_eq!(written, [text("x", "1"), text(TAG, "a"), text(TAG, "b")]);

        let fields = vec![text(KEYGUARD_TAG, "old"), text("x", "1")];
        let written = write(
            &fields,
            ItemType::Login,
            Switches::default(),
            Value::Tags(&tags),
        )
        .unwrap();
        assert_eq!(
            written,
            [
                text(TAG, "a"),
                text(TAG, "b"),
                text(KEYGUARD_TAG, "a"),
                text(KEYGUARD_TAG, "b"),
                text("x", "1"),
            ]
        );
        let data = decode(&written, ItemType::Login, Switches::default());
        assert_eq!(data.tags, ["a", "b"]);

        let off = Switches::default().without(Kind::Tags, true);
        let written =
            write(&fields, ItemType::Login, off, Value::Tags(&[])).unwrap();
        assert_eq!(written, [text(KEYGUARD_TAG, "old"), text("x", "1")]);
    }

    #[test]
    fn written_gpg_keys_and_environments_decode() {
        let key = GpgKey {
            private_key: Some("p".repeat(5000)),
            public_key: Some("pub".into()),
            fingerprint: Some("F".into()),
        };
        let fields = vec![hidden(KEYGUARD_GPG_PRIVATE_KEY, "old")];
        let written = write(
            &fields,
            ItemType::SecureNote,
            Switches::default(),
            Value::GpgKey(Some(&key)),
        )
        .unwrap();
        let data =
            decode(&written, ItemType::SecureNote, Switches::default());
        assert_eq!(data.gpg_key.as_ref(), Some(&key));
        assert_eq!(data.sources["gpgKey"], Source::Rbw);
        assert_eq!(data.fields.len(), written.len());
        // Keyguard's copy was rewritten too, and decodes on its own.
        let theirs: Vec<Field> = written
            .iter()
            .filter(|f| f.name.starts_with("keyguard."))
            .cloned()
            .collect();
        assert_eq!(
            decode(&theirs, ItemType::SecureNote, Switches::default())
                .gpg_key,
            Some(key)
        );
        assert!(write(
            &fields,
            ItemType::Login,
            Switches::default(),
            Value::GpgKey(None)
        )
        .is_err());
    }

    fn text(name: &str, value: &str) -> Field {
        Field::new(name, value, FieldType::Text)
    }

    fn hidden(name: &str, value: &str) -> Field {
        Field::new(name, value, FieldType::Hidden)
    }

    #[test]
    fn chunks_round_trip_and_cut_between_characters() {
        let value = "ä".repeat(CHUNK_MAX_BYTES); // 2 bytes each
        let fields = chunked("x", &value, FieldType::Hidden);
        assert_eq!(fields.len(), 3);
        assert!(fields[..2].iter().all(|f| f.value.len() <= CHUNK_MAX_BYTES));
        assert_eq!(fields[2].name, "x.v1.sha256");
        let all: Vec<_> = fields.iter().enumerate().collect();
        assert_eq!(
            decode_chunks("x", &all, FieldType::Hidden).unwrap().0,
            value
        );
        // A wrong hash, a missing part or a wrong type do not decode.
        let mut broken = fields.clone();
        broken[2].value = sha256_hex("other");
        let all: Vec<_> = broken.iter().enumerate().collect();
        assert!(decode_chunks("x", &all, FieldType::Hidden).is_none());
        let all: Vec<_> =
            fields.iter().enumerate().filter(|(i, _)| *i != 0).collect();
        assert!(decode_chunks("x", &all, FieldType::Hidden).is_none());
        let all: Vec<_> = fields.iter().enumerate().collect();
        assert!(decode_chunks("x", &all, FieldType::Text).is_none());
    }

    #[test]
    fn ours_win_over_keyguards_and_both_are_hidden() {
        let fields = vec![
            text(KEYGUARD_SSH_CERTIFICATE, "theirs"),
            text(SSH_CERTIFICATE, "ours"),
            text("note", "kept"),
            text(KEYGUARD_TAG, "a"),
            text(TAG, "b"),
            text(TAG, "c"),
        ];
        let data = decode(&fields, ItemType::SshKey, Switches::default());
        assert_eq!(data.ssh_certificate.as_deref(), Some("ours"));
        assert_eq!(data.tags, ["b", "c"]);
        assert_eq!(data.sources["sshCertificate"], Source::Rbw);
        assert_eq!(
            data.fields.iter().copied().collect::<Vec<_>>(),
            [0, 1, 3, 4, 5]
        );

        let only_keyguard = &fields[..1];
        let data =
            decode(only_keyguard, ItemType::SshKey, Switches::default());
        assert_eq!(data.ssh_certificate.as_deref(), Some("theirs"));
        assert_eq!(data.sources["sshCertificate"], Source::Keyguard);
    }

    #[test]
    fn kinds_apply_only_to_their_item_types() {
        let fields = vec![text(KEYGUARD_SSH_CERTIFICATE, "cert")];
        let data = decode(&fields, ItemType::Login, Switches::default());
        assert!(data.is_empty() && data.fields.is_empty());
    }

    #[test]
    fn switches_turn_kinds_off() {
        let fields = vec![text(KEYGUARD_TAG, "a"), text(TAG, "b")];
        let switches = Switches::default().without(Kind::Tags, true);
        let data = decode(&fields, ItemType::Login, switches);
        assert_eq!(data.tags, ["b"]);
        assert_eq!(data.fields.iter().copied().collect::<Vec<_>>(), [1]);
        let switches = Switches::default().without(Kind::Tags, false);
        assert!(decode(&fields, ItemType::Login, switches).is_empty());
    }

    #[test]
    fn bookmarks_keep_their_labels() {
        let fields = vec![
            text("prod", "ssh://root@example.org"),
            text("other", "https://example.org"),
            text(&format!("{SSH_BOOKMARK_PREFIX}web"), "ssh://web"),
        ];
        let data = decode(&fields, ItemType::SshKey, Switches::default());
        assert_eq!(
            data.ssh_bookmarks,
            [Bookmark {
                name: "web".into(),
                url: "ssh://web".into()
            }]
        );
        let data =
            decode(&fields[..2], ItemType::SshKey, Switches::default());
        assert_eq!(data.ssh_bookmarks[0].name, "prod");
        assert_eq!(data.fields.iter().copied().collect::<Vec<_>>(), [0]);
    }

    #[test]
    fn environments_are_always_chunked_and_parsed() {
        let doc = r#"{"version":1,"variables":[{"name":"A","source":{"kind":"literal","value":"1"}},{"name":"B","source":{"kind":"cipherField","cipherId":"x","field":"custom","name":"token"}},{"name":"C","source":{"kind":"future"}}]}"#;
        let mut fields =
            chunked(KEYGUARD_ENVIRONMENT, doc, FieldType::Hidden);
        let data = decode(&fields, ItemType::SecureNote, Switches::default());
        let env = data.environment.unwrap();
        assert_eq!(env.variables.len(), 3);
        assert_eq!(
            env.variables[1].source,
            VariableSource::Reference {
                item: "x".into(),
                field: Some("token".into())
            }
        );
        assert_eq!(env.variables[2].source, VariableSource::Unsupported);
        // A single field is not an environment.
        fields = vec![hidden(KEYGUARD_ENVIRONMENT, doc)];
        assert!(decode(&fields, ItemType::SecureNote, Switches::default())
            .environment
            .is_none());
    }

    #[test]
    fn gpg_keys_need_every_present_part_to_decode() {
        let key = "-----BEGIN PGP PRIVATE KEY BLOCK-----".repeat(200);
        let mut fields =
            chunked(KEYGUARD_GPG_PRIVATE_KEY, &key, FieldType::Hidden);
        fields.push(text(KEYGUARD_GPG_FINGERPRINT, "ABCD"));
        let data = decode(&fields, ItemType::SecureNote, Switches::default());
        let gpg = data.gpg_key.unwrap();
        assert_eq!(gpg.private_key.as_deref(), Some(key.as_str()));
        assert_eq!(gpg.fingerprint.as_deref(), Some("ABCD"));
        assert_eq!(data.fields.len(), fields.len());
        fields.remove(0);
        assert!(decode(&fields, ItemType::SecureNote, Switches::default())
            .gpg_key
            .is_none());
    }

    #[test]
    fn prf_documents_are_read() {
        let doc = r#"{"version":1,"credentials":[{"credentialId":"abc","prfSecret":"c2VjcmV0"}]}"#;
        let fields = vec![hidden(KEYGUARD_PASSKEY_PRF, doc)];
        let data = decode(&fields, ItemType::Login, Switches::default());
        assert_eq!(data.passkey_prf[0].credential_id, "abc");
        assert_eq!(
            data.passkey_prf[0].prf_secret.as_deref(),
            Some("c2VjcmV0")
        );
        let fields = vec![hidden(KEYGUARD_PASSKEY_PRF, r#"{"version":2}"#)];
        assert!(
            decode(&fields, ItemType::Login, Switches::default()).is_empty()
        );
    }

    #[test]
    fn environment_documents_round_trip() {
        let variables = vec![
            Variable {
                name: "A".into(),
                source: VariableSource::Literal { value: "1".into() },
            },
            Variable {
                name: "B".into(),
                source: VariableSource::Reference {
                    item: "x".into(),
                    field: None,
                },
            },
            Variable {
                name: "C".into(),
                source: VariableSource::Unset,
            },
        ];
        let doc = Environment::document_of(&variables).unwrap();
        assert_eq!(Environment::parse(&doc).unwrap().variables, variables);
    }
}
