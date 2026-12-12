//! `rbw env`: an environment kept in a secure note (`rbw::item_fields`),
//! as shell exports, dotenv or JSON, or set for a command.

use super::*;

/// How `rbw env` prints an environment.
#[derive(Debug, Clone, Copy, Default, clap::ValueEnum)]
pub enum EnvFormat {
    /// `export NAME='value'` lines, for `eval`.
    #[default]
    Shell,
    /// `NAME="value"` lines.
    Dotenv,
    /// One JSON object.
    Json,
}

/// The variables of the environment in the entry, with every value read
/// (references from the other items of the same account).
fn resolve_environment(
    db: &rbw::db::Db,
    decrypted: &DecryptedCipher,
    desc: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    use rbw::item_fields::VariableSource;
    let data = crate::item_settings::item_data(
        &decrypted.fields,
        &decrypted.data,
        &crate::item_settings::features(),
    );
    let environment = data
        .environment
        .with_context(|| format!("'{desc}' holds no environment"))?;
    let mut variables = Vec::new();
    let mut names = std::collections::HashSet::new();
    for variable in environment.variables {
        let name = variable.name;
        anyhow::ensure!(
            crate::item_settings::valid_variable_name(&name),
            "'{name}' is not a valid variable name"
        );
        anyhow::ensure!(names.insert(name.clone()), "'{name}' is set twice");
        let value = match variable.source {
            VariableSource::Literal { value } => value,
            VariableSource::Unset => {
                anyhow::bail!("{name} has no value yet")
            }
            VariableSource::Unsupported => {
                anyhow::bail!("{name} is of a kind this rbw does not support")
            }
            VariableSource::Reference { item, field } => {
                let entry = db
                    .entries
                    .iter()
                    .find(|entry| entry.id == item && !entry.deleted)
                    .with_context(|| {
                        format!("{name}: the item it reads ({item}) is gone")
                    })?;
                let other = decrypt_cipher(entry)?;
                match field {
                    None => match &other.data {
                        DecryptedData::Login {
                            password: Some(password),
                            ..
                        } => password.clone(),
                        _ => anyhow::bail!(
                            "{name}: '{}' has no password",
                            other.name
                        ),
                    },
                    Some(field) => {
                        let mut found = other
                            .fields
                            .iter()
                            .filter(|f| f.name.as_deref() == Some(&field));
                        let value = found.next().with_context(|| {
                            format!(
                                "{name}: '{}' has no field '{field}'",
                                other.name
                            )
                        })?;
                        anyhow::ensure!(
                            found.next().is_none(),
                            "{name}: '{}' has more than one field '{field}'",
                            other.name
                        );
                        value.value.clone().unwrap_or_default()
                    }
                }
            }
        };
        anyhow::ensure!(!value.contains('\0'), "{name} contains a NUL byte");
        variables.push((name, value));
    }
    Ok(variables)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Prints the environment in `format`, or with `command` runs it with
/// the variables set and returns its exit status.
#[allow(clippy::too_many_arguments)]
pub fn env(
    needles: Vec<Needle>,
    username: Option<&str>,
    folder: Option<&str>,
    collection: Option<&str>,
    org: Option<&str>,
    ignore_case: bool,
    force_exact: bool,
    format: EnvFormat,
    command: &[OsString],
) -> anyhow::Result<Option<std::process::ExitStatus>> {
    unlock(None, None)?;
    let db = load_db()?;
    let desc = needles
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let (_, decrypted) = find_entry(
        &db,
        needles,
        username,
        folder,
        collection,
        org,
        ignore_case,
        force_exact,
    )
    .with_context(|| format!("couldn't find entry for '{desc}'"))?;
    let variables = resolve_environment(&db, &decrypted, &desc)?;
    if !command.is_empty() {
        return run_inject_command(command, &variables).map(Some);
    }
    let mut out = String::new();
    match format {
        EnvFormat::Shell => {
            for (name, value) in &variables {
                writeln!(out, "export {name}={}", shell_quote(value))?;
            }
        }
        EnvFormat::Dotenv => {
            for (name, value) in &variables {
                writeln!(out, "{name}={}", serde_json::to_string(value)?)?;
            }
        }
        EnvFormat::Json => {
            let object: serde_json::Map<String, serde_json::Value> =
                variables
                    .into_iter()
                    .map(|(name, value)| {
                        (name, serde_json::Value::String(value))
                    })
                    .collect();
            out = serde_json::to_string_pretty(&object)? + "\n";
        }
    }
    print!("{out}");
    Ok(None)
}

#[cfg(test)]
mod tests {
    #[test]
    fn shell_quoting_survives_quotes() {
        assert_eq!(super::shell_quote("it's"), r"'it'\''s'");
    }
}
