// Links between entries and entries whose password follows another one.
//
// Both live in plain text custom fields, so they survive every Bitwarden
// client. rbw's own (`item_settings.rs` has the naming scheme):
//
//   dev.pschmitt.rbw.link.N  = <uuid>   linked items
//   dev.pschmitt.rbw.follows = <uuid>   this entry's password is a copy of
//                                       that entry's one
//
// and the ones it also reads, with rbw's own taking precedence:
//
//   keyguard.link.N = keyguard://cipher/<uuid>   Keyguard's "Linked items"
//   rbw.follows     = <the same>                 rbw's name before the scheme
//
// Keyguard's links are rbw's own convention too: Keyguard shows "Linked
// items" and "Referenced by" for them, so rbw keeps writing them next to
// its own. Values may be a bare id or a `keyguard://cipher/` one. Whenever
// rbw changes the password of an entry, it copies the new password into
// every entry that follows it (and on, to theirs). Changes made in another
// client are caught by `rbw follows sync`, which `rbw audit` and the UIs
// point to when a follower drifted.

use super::*;

pub const FOLLOWS_FIELD: &str = "dev.pschmitt.rbw.follows";
pub const LEGACY_FOLLOWS_FIELD: &str = "rbw.follows";
pub const LINK_FIELD_PREFIX: &str = "dev.pschmitt.rbw.link.";
pub const KEYGUARD_LINK_PREFIX: &str = "keyguard.link.";
pub const CIPHER_URI_PREFIX: &str = "keyguard://cipher/";

// `keyguard://cipher/<uuid>` for an entry id.
pub fn cipher_uri(id: &str) -> String {
    format!("{CIPHER_URI_PREFIX}{}", id.to_ascii_lowercase())
}

// The entry id a `keyguard://cipher/<uuid>` value points at, the way
// Keyguard parses it: trimmed, and the id must be a UUID.
pub fn parse_cipher_uri(value: &str) -> Option<String> {
    let id = value.trim().strip_prefix(CIPHER_URI_PREFIX)?;
    if id.is_empty() || id.contains(['/', '?', '#']) {
        return None;
    }
    uuid::Uuid::parse_str(id)
        .ok()
        .map(|uuid| uuid.hyphenated().to_string())
}

// The entry id a relation field's value points at: a bare id (rbw's own
// fields) or `keyguard://cipher/<uuid>`.
pub fn parse_reference(value: &str) -> Option<String> {
    parse_cipher_uri(value).or_else(|| {
        uuid::Uuid::parse_str(value.trim())
            .ok()
            .map(|uuid| uuid.hyphenated().to_string())
    })
}

// The 1-based index of a link field name under `prefix`.
fn indexed(name: &str, prefix: &str) -> Option<u32> {
    let digits = name.strip_prefix(prefix)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|&index| index > 0)
}

fn is_follows_name(name: &str) -> bool {
    name == FOLLOWS_FIELD || name == LEGACY_FOLLOWS_FIELD
}

type Features = rbw::config::FeaturesConfig;

fn is_text(field: &DecryptedField) -> bool {
    matches!(field.ty, None | Some(rbw::api::FieldType::Text))
}

// Whether a field is one of the relation fields rbw honours (shown as
// relations, not as plain custom fields, by the UIs). A switched-off one
// (`features.*`) is a plain field.
pub fn is_relation_field(field: &DecryptedField) -> bool {
    is_relation_field_with(field, &crate::item_settings::features())
}

fn is_relation_field_with(
    field: &DecryptedField,
    features: &Features,
) -> bool {
    is_text(field)
        && field.name.as_deref().is_some_and(|name| {
            let honoured = (features.follows && is_follows_name(name))
                || (features.links
                    && indexed(name, LINK_FIELD_PREFIX).is_some())
                || (features.keyguard_links()
                    && indexed(name, KEYGUARD_LINK_PREFIX).is_some());
            honoured
                && field.value.as_deref().and_then(parse_reference).is_some()
        })
}

// The entry this one's password follows: rbw's field, else its old name
// (none when `features.follows` is off).
pub fn follows_target(fields: &[DecryptedField]) -> Option<String> {
    follows_target_with(fields, &crate::item_settings::features())
}

fn follows_target_with(
    fields: &[DecryptedField],
    features: &Features,
) -> Option<String> {
    if !features.follows {
        return None;
    }
    [FOLLOWS_FIELD, LEGACY_FOLLOWS_FIELD]
        .iter()
        .find_map(|wanted| {
            fields
                .iter()
                .filter(|field| is_text(field))
                .filter(|field| field.name.as_deref() == Some(*wanted))
                .find_map(|field| {
                    field.value.as_deref().and_then(parse_reference)
                })
        })
}

// The entries this one links to, in index order, without duplicates: rbw's
// own links when there are any, else Keyguard's (each only when its
// `features.*` switch is on).
pub fn linked_ids(fields: &[DecryptedField]) -> Vec<String> {
    linked_ids_with(fields, &crate::item_settings::features())
}

fn linked_ids_with(
    fields: &[DecryptedField],
    features: &Features,
) -> Vec<String> {
    let under = |prefix: &str| -> Vec<(u32, String)> {
        fields
            .iter()
            .filter(|field| is_text(field))
            .filter_map(|field| {
                let index = indexed(field.name.as_deref()?, prefix)?;
                let id = parse_reference(field.value.as_deref()?)?;
                Some((index, id))
            })
            .collect()
    };
    let own = if features.links {
        under(LINK_FIELD_PREFIX)
    } else {
        Vec::new()
    };
    let mut links = if !own.is_empty() {
        own
    } else if features.keyguard_links() {
        under(KEYGUARD_LINK_PREFIX)
    } else {
        Vec::new()
    };
    links.sort_by_key(|(index, _)| *index);
    let mut ids: Vec<String> = Vec::new();
    for (_, id) in links {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowStatus {
    // Same password as the entry it follows.
    InSync,
    // A different password: `rbw follows sync` copies the leader's.
    Drifted,
    // The entry it follows is gone (deleted, or not in this account).
    MissingLeader,
}

impl std::fmt::Display for FollowStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InSync => "in sync",
            Self::Drifted => "drifted",
            Self::MissingLeader => "leader missing",
        })
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EntryRef {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FollowRelation {
    pub follower: EntryRef,
    pub leader_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leader: Option<EntryRef>,
    pub status: FollowStatus,
}

// What the UIs show about one entry: what it follows, what follows it,
// what it links to and what links to it.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EntryRelations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follows: Option<FollowRelation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub followers: Vec<FollowRelation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<EntryRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked_from: Vec<EntryRef>,
}

impl EntryRelations {
    pub fn is_empty(&self) -> bool {
        self.follows.is_none()
            && self.followers.is_empty()
            && self.links.is_empty()
            && self.linked_from.is_empty()
    }
}

// SHA-256 of a password: enough to tell whether two entries share one,
// without keeping the passwords around (the TUI keeps an index per vault).
fn digest(password: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(password.as_bytes()).into()
}

// Every live entry of the db with what the relations need from it.
#[derive(Clone)]
struct Node {
    entry: rbw::db::Entry,
    name: String,
    user: Option<String>,
    password: Option<[u8; 32]>,
    follows: Option<String>,
    links: Vec<String>,
}

impl Node {
    fn entry_ref(&self) -> EntryRef {
        EntryRef {
            id: self.entry.id.clone(),
            name: self.name.clone(),
            user: self.user.clone(),
        }
    }
}

// The relations of a whole vault, built once from its decrypted entries.
#[derive(Clone, Default)]
pub struct RelationIndex {
    nodes: Vec<Node>,
}

impl RelationIndex {
    pub fn build(db: &rbw::db::Db) -> Self {
        let live: Vec<&rbw::db::Entry> =
            db.entries.iter().filter(|entry| !entry.deleted).collect();
        let _prefetched = prefetch_cipher_decrypts(live.iter().copied());
        let nodes = live
            .into_iter()
            .filter_map(|entry| match decrypt_cipher(entry) {
                Ok(cipher) => Some((entry, cipher)),
                Err(e) => {
                    log::warn!("failed to decrypt entry: {e}");
                    None
                }
            })
            .map(|(entry, cipher)| {
                let (user, password) = match &cipher.data {
                    DecryptedData::Login {
                        username, password, ..
                    } => (username.clone(), password.as_deref().map(digest)),
                    _ => (None, None),
                };
                Node {
                    entry: entry.clone(),
                    follows: follows_target(&cipher.fields),
                    links: linked_ids(&cipher.fields),
                    name: cipher.name,
                    user,
                    password,
                }
            })
            .collect();
        Self { nodes }
    }

    fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|node| node.entry.id == id)
    }

    fn relation(&self, follower: &Node, leader_id: &str) -> FollowRelation {
        let leader = self.node(leader_id);
        let status = match leader {
            None => FollowStatus::MissingLeader,
            Some(leader) if leader.password == follower.password => {
                FollowStatus::InSync
            }
            Some(_) => FollowStatus::Drifted,
        };
        FollowRelation {
            follower: follower.entry_ref(),
            leader_id: leader_id.to_string(),
            leader: leader.map(Node::entry_ref),
            status,
        }
    }

    // Every follow relation of the vault.
    pub fn follow_relations(&self) -> Vec<FollowRelation> {
        let mut relations: Vec<FollowRelation> = self
            .nodes
            .iter()
            .filter_map(|node| {
                node.follows
                    .as_deref()
                    .map(|leader| self.relation(node, leader))
            })
            .collect();
        relations.sort_by(|a, b| {
            a.leader
                .as_ref()
                .map(|l| l.name.as_str())
                .cmp(&b.leader.as_ref().map(|l| l.name.as_str()))
                .then_with(|| a.follower.name.cmp(&b.follower.name))
        });
        relations
    }

    // For each entry that follows another one (directly or along a chain),
    // the entry at the start of the chain. Entries sharing a root share
    // their password on purpose, so password reuse checks skip them.
    pub fn follow_roots(&self) -> std::collections::HashMap<String, String> {
        let follows: std::collections::HashMap<&str, &str> = self
            .nodes
            .iter()
            .filter_map(|node| {
                Some((node.entry.id.as_str(), node.follows.as_deref()?))
            })
            .collect();
        follows
            .keys()
            .map(|&id| {
                let mut current = id;
                for _ in 0..=follows.len() {
                    match follows.get(current) {
                        Some(leader) => current = leader,
                        None => break,
                    }
                }
                (id.to_string(), current.to_string())
            })
            .collect()
    }

    // The relations of one entry, for `rbw show`, the TUI and the
    // extension.
    pub fn relations(&self, id: &str) -> EntryRelations {
        let Some(this) = self.node(id) else {
            return EntryRelations::default();
        };
        let by_id = |id: &String| -> EntryRef {
            self.node(id).map_or_else(
                || EntryRef {
                    id: id.clone(),
                    name: id.clone(),
                    user: None,
                },
                Node::entry_ref,
            )
        };
        let mut followers: Vec<FollowRelation> = self
            .nodes
            .iter()
            .filter(|node| node.follows.as_deref() == Some(id))
            .map(|node| self.relation(node, id))
            .collect();
        followers.sort_by(|a, b| a.follower.name.cmp(&b.follower.name));
        let mut linked_from: Vec<EntryRef> = self
            .nodes
            .iter()
            .filter(|node| node.links.iter().any(|link| link == id))
            .map(Node::entry_ref)
            .collect();
        linked_from.sort_by(|a, b| a.name.cmp(&b.name));
        EntryRelations {
            follows: this
                .follows
                .as_deref()
                .map(|leader| self.relation(this, leader)),
            followers,
            links: this.links.iter().map(by_id).collect(),
            linked_from,
        }
    }

    // The logins an entry could follow (for the UIs' pickers): every live
    // login but itself and the ones that (indirectly) follow it.
    pub fn leader_candidates(&self, id: &str) -> Vec<EntryRef> {
        let roots_at = |start: &str| -> bool {
            let mut current = Some(start.to_string());
            for _ in 0..=self.nodes.len() {
                let Some(c) = current else { return false };
                if c == id {
                    return true;
                }
                current = self.node(&c).and_then(|n| n.follows.clone());
            }
            false
        };
        let mut candidates: Vec<EntryRef> = self
            .nodes
            .iter()
            .filter(|node| {
                matches!(node.entry.data, rbw::db::EntryData::Login { .. })
            })
            .filter(|node| !node.entry.archived)
            .filter(|node| !roots_at(&node.entry.id))
            .map(Node::entry_ref)
            .collect();
        candidates.sort_by(|a, b| {
            a.name.to_lowercase().cmp(&b.name.to_lowercase())
        });
        candidates
    }
}

// Every follow relation of the active account's vault.
pub fn follow_relations(db: &rbw::db::Db) -> Vec<FollowRelation> {
    RelationIndex::build(db).follow_relations()
}

pub fn entry_relations(db: &rbw::db::Db, id: &str) -> EntryRelations {
    RelationIndex::build(db).relations(id)
}

// Copy `password` into every entry that follows `leader_id` (and on, to the
// entries following those). Returns the names of the entries it changed.
// Followers that already have it are left alone.
pub fn propagate_password(
    db: &mut rbw::db::Db,
    leader_id: &str,
    password: &str,
) -> anyhow::Result<Vec<String>> {
    let mut updated = Vec::new();
    let mut visited = std::collections::HashSet::new();
    visited.insert(leader_id.to_string());
    let mut queue = std::collections::VecDeque::from([leader_id.to_string()]);
    while let Some(leader) = queue.pop_front() {
        let wanted = Some(digest(password));
        let followers: Vec<(rbw::db::Entry, String, bool)> =
            RelationIndex::build(db)
                .nodes
                .into_iter()
                .filter(|node| {
                    node.follows.as_deref() == Some(leader.as_str())
                })
                .filter(|node| {
                    matches!(
                        node.entry.data,
                        rbw::db::EntryData::Login { .. }
                    )
                })
                .map(|node| {
                    let same = node.password == wanted;
                    (node.entry, node.name, same)
                })
                .collect();
        for (entry, name, same) in followers {
            if !visited.insert(entry.id.clone()) {
                continue;
            }
            if !same {
                write_entry_update(
                    db,
                    &entry,
                    None,
                    None,
                    Some(password),
                    None,
                    &[],
                    None,
                    &[],
                    true,
                    &[],
                )
                .with_context(|| {
                    format!("couldn't update follower {name}")
                })?;
                rbw::audit::note_item(None, &entry.id, Some(&name));
                updated.push(name);
            }
            queue.push_back(entry.id);
        }
    }
    Ok(updated)
}

// After rbw changed an entry's password: copy it to the followers and say
// so on stderr. The entry itself is already written, so a failure here is
// reported as a committed write.
pub(super) fn after_password_change(
    db: &mut rbw::db::Db,
    leader_id: &str,
    password: &str,
    quiet: bool,
) -> anyhow::Result<Vec<String>> {
    let updated = propagate_password(db, leader_id, password)
        .map_err(write_committed_error)?;
    if !quiet && !updated.is_empty() {
        eprintln!(
            "Also updated the password of {}: {}",
            if updated.len() == 1 {
                "1 entry following it".to_string()
            } else {
                format!("{} entries following it", updated.len())
            },
            updated.join(", ")
        );
    }
    Ok(updated)
}

// Copy each drifted follower's leader password into it. Returns the
// relations it fixed.
pub fn sync_followers(
    db: &mut rbw::db::Db,
) -> anyhow::Result<Vec<FollowRelation>> {
    let drifted: Vec<FollowRelation> = follow_relations(db)
        .into_iter()
        .filter(|relation| relation.status == FollowStatus::Drifted)
        .collect();
    let mut leaders: Vec<&str> =
        drifted.iter().map(|r| r.leader_id.as_str()).collect();
    leaders.sort_unstable();
    leaders.dedup();
    for leader_id in leaders {
        let entry = db
            .entries
            .iter()
            .find(|entry| entry.id == leader_id)
            .cloned()
            .context("leader disappeared")?;
        let DecryptedData::Login {
            password: Some(password),
            ..
        } = decrypt_cipher(&entry)?.data
        else {
            continue;
        };
        propagate_password(db, leader_id, &password)?;
    }
    Ok(drifted)
}

// Rewrite an entry's custom fields: drop its follows fields (rbw's and the
// old name) and, with a leader, add rbw's follows field and a link to the
// leader under both rbw's and Keyguard's names where it is missing. When
// rbw's links start here, Keyguard's are copied to them first: rbw's take
// precedence once there are any.
fn relation_fields(
    entry: &rbw::db::Entry,
    leader_id: Option<&str>,
) -> anyhow::Result<Vec<rbw::db::Field>> {
    let features = crate::item_settings::features();
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    let mut fields = Vec::new();
    // Per link convention: the highest index and the ids linked to.
    let mut own: (u32, Vec<String>) = (0, Vec::new());
    let mut keyguard: (u32, Vec<String>) = (0, Vec::new());
    for field in &entry.fields {
        let name = field
            .name
            .as_deref()
            .map(|name| crate::actions::decrypt(name, key, org_id))
            .transpose()?;
        let value = field
            .value
            .as_deref()
            .map(|value| crate::actions::decrypt(value, key, org_id))
            .transpose()?;
        let text = matches!(field.ty, None | Some(rbw::api::FieldType::Text));
        if text && name.as_deref().is_some_and(is_follows_name) {
            continue;
        }
        let target = value.as_deref().and_then(parse_reference);
        for (prefix, links) in [
            (LINK_FIELD_PREFIX, &mut own),
            (KEYGUARD_LINK_PREFIX, &mut keyguard),
        ] {
            if let Some(index) =
                name.as_deref().and_then(|name| indexed(name, prefix))
            {
                links.0 = links.0.max(index);
                if let (true, Some(target)) = (text, target.clone()) {
                    links.1.push(target);
                }
            }
        }
        fields.push(field.clone());
    }
    if let Some(leader_id) = leader_id {
        let text_field =
            |name: &str, value: &str| -> anyhow::Result<rbw::db::Field> {
                Ok(rbw::db::Field {
                    ty: Some(rbw::api::FieldType::Text),
                    name: Some(crate::actions::encrypt(name, key, org_id)?),
                    value: Some(crate::actions::encrypt(value, key, org_id)?),
                    linked_id: None,
                })
            };
        fields.push(text_field(FOLLOWS_FIELD, leader_id)?);
        // rbw's links start here: Keyguard's are copied to them, or they
        // would stop counting once rbw's own take precedence.
        if features.keyguard_links() && own.1.is_empty() {
            for id in &keyguard.1 {
                own.0 += 1;
                own.1.push(id.clone());
                fields.push(text_field(
                    &format!("{LINK_FIELD_PREFIX}{}", own.0),
                    id,
                )?);
            }
        }
        if features.links && !own.1.iter().any(|id| id == leader_id) {
            fields.push(text_field(
                &format!("{LINK_FIELD_PREFIX}{}", own.0 + 1),
                leader_id,
            )?);
        }
        if features.keyguard_links()
            && !keyguard.1.iter().any(|id| id == leader_id)
        {
            fields.push(text_field(
                &format!("{KEYGUARD_LINK_PREFIX}{}", keyguard.0 + 1),
                &cipher_uri(leader_id),
            )?);
        }
    }
    Ok(fields)
}

// Make `follower` follow `leader` (or, without one, stop following) and,
// when following, give it the leader's password right away.
pub fn set_follows(
    db: &mut rbw::db::Db,
    follower: &rbw::db::Entry,
    leader: Option<&rbw::db::Entry>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(follower.data, rbw::db::EntryData::Login { .. }),
        "only a login can follow another entry's password"
    );
    anyhow::ensure!(
        crate::item_settings::features().follows,
        "following is switched off (features.follows)"
    );
    if let Some(leader) = leader {
        anyhow::ensure!(
            leader.id != follower.id,
            "an entry can't follow itself"
        );
        anyhow::ensure!(
            matches!(leader.data, rbw::db::EntryData::Login { .. }),
            "only a login's password can be followed"
        );
        // Following must not close a loop (a follows b follows a).
        let nodes = RelationIndex::build(db).nodes;
        let mut current = Some(leader.id.clone());
        let mut steps = 0;
        while let Some(id) = current {
            anyhow::ensure!(
                id != follower.id,
                "that would make the entries follow each other"
            );
            steps += 1;
            if steps > nodes.len() {
                break;
            }
            current = nodes
                .iter()
                .find(|node| node.entry.id == id)
                .and_then(|node| node.follows.clone());
        }
    }
    let fields = relation_fields(follower, leader.map(|l| l.id.as_str()))?;
    let access_token = db.access_token.clone().context("not logged in")?;
    let refresh_token = db.refresh_token.clone().context("not logged in")?;
    let (tokens, ()) = rbw::actions::edit(
        &access_token,
        &refresh_token,
        &follower.id,
        follower.org_id.as_deref(),
        follower.key.as_deref(),
        &follower.name,
        &follower.data,
        &fields,
        follower.notes.as_deref(),
        follower.folder_id.as_deref(),
        &follower.history,
        &follower.cipher_write_meta(),
    )?;
    after_server_write(db, tokens)?;
    if let Some(leader) = leader {
        let leader = db
            .entries
            .iter()
            .find(|entry| entry.id == leader.id)
            .cloned()
            .context("leader disappeared")?;
        if let DecryptedData::Login {
            password: Some(password),
            ..
        } = decrypt_cipher(&leader)?.data
        {
            propagate_password(db, &leader.id, &password)
                .map_err(write_committed_error)?;
        }
    }
    Ok(())
}

// `rbw follows list`: every follow relation and whether it is in sync.
pub fn follows_list(output: OutputMode) -> anyhow::Result<()> {
    unlock(None, None)?;
    let db = load_db()?;
    let relations = follow_relations(&db);
    if output_is_structured(output) {
        return write_serialized_pretty(
            &relations,
            output,
            "failed to write follow relations to stdout",
        );
    }
    if relations.is_empty() {
        eprintln!("No entry follows another one's password.");
        return Ok(());
    }
    let columns = [
        TableColumn {
            header: "follower",
            style: TableColumnStyle::Name,
        },
        TableColumn {
            header: "user",
            style: TableColumnStyle::User,
        },
        TableColumn {
            header: "follows",
            style: TableColumnStyle::Name,
        },
        TableColumn {
            header: "status",
            style: TableColumnStyle::Default,
        },
    ];
    let rows: Vec<Vec<String>> = relations
        .iter()
        .map(|relation| {
            vec![
                relation.follower.name.clone(),
                relation.follower.user.clone().unwrap_or_default(),
                relation.leader.as_ref().map_or_else(
                    || relation.leader_id.clone(),
                    |leader| leader.name.clone(),
                ),
                relation.status.to_string(),
            ]
        })
        .collect();
    print_table(&columns, &rows, "")?;
    let drifted = relations
        .iter()
        .filter(|relation| relation.status == FollowStatus::Drifted)
        .count();
    if drifted > 0 {
        eprintln!("{drifted} out of sync; `rbw follows sync` fixes that");
    }
    Ok(())
}

// `rbw follows set`/`unset`: make the entry follow `leader`'s password, or
// stop following.
#[allow(clippy::too_many_arguments)]
pub fn follows_set(
    needles: Vec<Needle>,
    username: Option<&str>,
    folder: Option<&str>,
    collection: Option<&str>,
    org: Option<&str>,
    ignore_case: bool,
    force_exact: bool,
    leader: Option<Needle>,
) -> anyhow::Result<()> {
    unlock(None, None)?;
    crate::actions::sync()?;
    let mut db = load_db()?;
    let (follower, follower_cipher) = find_entry(
        &db,
        needles,
        username,
        folder,
        collection,
        org,
        ignore_case,
        force_exact,
    )
    .context("couldn't find the entry")?;
    let leader = leader
        .map(|needle| {
            let desc = needle.to_string();
            find_entry(
                &db,
                vec![needle],
                None,
                None,
                None,
                None,
                false,
                false,
            )
            .with_context(|| format!("couldn't find entry for '{desc}'"))
        })
        .transpose()?;
    let c = stdout_supports_color();
    if let Some((leader, leader_cipher)) = &leader {
        set_follows(&mut db, &follower, Some(leader))?;
        println!(
            "{} now follows the password of {}",
            style::name(&follower_cipher.name, c),
            style::name(&leader_cipher.name, c)
        );
    } else {
        anyhow::ensure!(
            follows_target(&follower_cipher.fields).is_some(),
            "{} doesn't follow another entry",
            follower_cipher.name
        );
        set_follows(&mut db, &follower, None)?;
        println!(
            "{} no longer follows another entry's password",
            style::name(&follower_cipher.name, c)
        );
    }
    Ok(())
}

// `rbw follows sync`: copy the leader's password into every drifted
// follower.
pub fn follows_sync() -> anyhow::Result<()> {
    unlock(None, None)?;
    crate::actions::sync()?;
    let mut db = load_db()?;
    let fixed = sync_followers(&mut db)?;
    if fixed.is_empty() {
        eprintln!("All followers are in sync.");
    }
    for relation in &fixed {
        println!(
            "{}: copied the password of {}",
            relation.follower.name,
            relation
                .leader
                .as_ref()
                .map_or(relation.leader_id.as_str(), |l| l.name.as_str())
        );
    }
    let missing = follow_relations(&db)
        .iter()
        .filter(|r| r.status == FollowStatus::MissingLeader)
        .count();
    if missing > 0 {
        eprintln!(
            "{missing} follow an entry that is gone; see `rbw follows list`"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, value: &str) -> DecryptedField {
        DecryptedField {
            name: Some(name.to_string()),
            value: Some(value.to_string()),
            ty: Some(rbw::api::FieldType::Text),
            linked_id: None,
        }
    }

    const A: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const B: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

    #[test]
    fn cipher_uris_parse_like_keyguard() {
        assert_eq!(parse_cipher_uri(&cipher_uri(A)).as_deref(), Some(A));
        assert_eq!(
            parse_cipher_uri(&format!(
                " {CIPHER_URI_PREFIX}{} ",
                A.to_uppercase()
            ))
            .as_deref(),
            Some(A)
        );
        assert_eq!(parse_cipher_uri("keyguard://cipher/"), None);
        assert_eq!(parse_cipher_uri("keyguard://cipher/nope"), None);
        assert_eq!(parse_cipher_uri(&format!("{}/x", cipher_uri(A))), None);
        assert_eq!(parse_cipher_uri(A), None);
    }

    #[test]
    fn follows_and_links_are_read_from_text_fields() {
        let mut hidden = field(FOLLOWS_FIELD, &cipher_uri(B));
        hidden.ty = Some(rbw::api::FieldType::Hidden);
        let fields = vec![
            field("keyguard.link.2", &cipher_uri(B)),
            hidden,
            field("keyguard.link.1", &cipher_uri(A)),
            field("keyguard.link.3", &cipher_uri(A)),
            field("keyguard.link.0", &cipher_uri(B)),
            field("keyguard.link.x", &cipher_uri(B)),
            field(FOLLOWS_FIELD, &cipher_uri(A)),
            field("Related", &cipher_uri(B)),
        ];
        assert_eq!(follows_target(&fields).as_deref(), Some(A));
        assert_eq!(linked_ids(&fields), vec![A.to_string(), B.to_string()]);
        assert!(is_relation_field(&fields[0]));
        assert!(!is_relation_field(&fields[1]));
        assert!(!is_relation_field(&fields[4]));
        assert!(!is_relation_field(&fields[7]));
    }

    #[test]
    fn own_fields_take_precedence_over_keyguard_and_the_old_name() {
        let fields = vec![
            field(LEGACY_FOLLOWS_FIELD, &cipher_uri(B)),
            field("keyguard.link.1", &cipher_uri(B)),
            field(FOLLOWS_FIELD, A),
            field("dev.pschmitt.rbw.link.1", A),
        ];
        assert_eq!(follows_target(&fields).as_deref(), Some(A));
        assert_eq!(linked_ids(&fields), vec![A.to_string()]);
        assert!(fields.iter().all(is_relation_field));
        // Only the old names: they still count.
        assert_eq!(follows_target(&fields[..2]).as_deref(), Some(B));
        assert_eq!(linked_ids(&fields[..2]), vec![B.to_string()]);
        assert_eq!(parse_reference(&A.to_uppercase()).as_deref(), Some(A));
        assert_eq!(parse_reference("nope"), None);
    }

    #[test]
    fn switched_off_relations_are_plain_fields() {
        let fields = vec![
            field(FOLLOWS_FIELD, A),
            field("dev.pschmitt.rbw.link.1", A),
            field("keyguard.link.1", &cipher_uri(B)),
        ];
        let mut features = Features {
            follows: false,
            ..Features::default()
        };
        assert_eq!(follows_target_with(&fields, &features), None);
        assert!(!is_relation_field_with(&fields[0], &features));
        assert_eq!(linked_ids_with(&fields, &features), vec![A.to_string()]);
        // All of Keyguard's fields off, or only its links.
        for (enabled, links) in [(false, true), (true, false)] {
            features.keyguard_compat.enabled = enabled;
            features.keyguard_compat.links = links;
            assert_eq!(
                linked_ids_with(&fields, &features),
                vec![A.to_string()]
            );
            assert!(!is_relation_field_with(&fields[2], &features));
        }
        // Keyguard's links are links: off with them.
        features.keyguard_compat =
            rbw::config::KeyguardCompatConfig::default();
        features.links = false;
        assert_eq!(linked_ids_with(&fields, &features), Vec::<String>::new());
        assert!(!is_relation_field_with(&fields[1], &features));
        assert!(!is_relation_field_with(&fields[2], &features));
    }
}
