//! The kubeconfig context of a honeytoken, in a file such as `~/.kube/config`.
//!
//! A honeytoken is one cluster, one user and one context. They are added to the
//! file and removed from it by name, and the other entries, the comments and the
//! layout of the file stay as they are. The decisions read the file with
//! `serde_yaml_ng`, which also rejects an invalid file. The edits go through
//! `yaml_edit`, which keeps the text that is not edited.

use std::path::Path;
use std::str::FromStr;

use serde_yaml_ng::{Mapping, Value};
use yaml_edit::{Document, Sequence, YamlNode};

use crate::honeytoken::PlacementError;
use crate::honeytoken::placement::{FileEdit, Overwrite, RemoveDecision};

/// The content of a new kubeconfig, before the entries of the honeytoken.
const NEW_KUBECONFIG: &str = "apiVersion: v1\nkind: Config\n";

const CLUSTERS: &str = "clusters";
const USERS: &str = "users";
const CONTEXTS: &str = "contexts";
const CURRENT_CONTEXT: &str = "current-context";

/// The entries that the kubeconfig of a honeytoken adds to a file.
#[derive(Debug)]
pub struct Identity {
    /// The kubeconfig that GitGuardian generated.
    generated: String,
    context_name: String,
    cluster_name: String,
    user_name: String,
    context: Value,
    cluster: Value,
    user: Value,
    /// The bearer token of the user, if it has one.
    bearer: Option<String>,
}

impl Identity {
    /// Reads the entries of the context `context_name` of the generated
    /// `kubeconfig`.
    pub fn new(kubeconfig: &str, context_name: &str) -> Result<Self, PlacementError> {
        let document = parse(kubeconfig, "the generated kubeconfig")?;
        let context = find(
            named_list(&document, CONTEXTS, "the generated kubeconfig")?,
            context_name,
        )
        .ok_or(PlacementError::InvalidGeneratedKubeconfig(
            "has no context of its name",
        ))?;
        let inner = context.get("context");
        let (Some(cluster_name), Some(user_name)) = (
            inner
                .and_then(|inner| inner.get("cluster"))
                .and_then(Value::as_str),
            inner
                .and_then(|inner| inner.get("user"))
                .and_then(Value::as_str),
        ) else {
            return Err(PlacementError::InvalidGeneratedKubeconfig(
                "has an unnamed context, cluster, or user",
            ));
        };
        let missing =
            PlacementError::InvalidGeneratedKubeconfig("is missing its cluster or user entry");
        let clusters = named_list(&document, CLUSTERS, "the generated kubeconfig")?;
        let users = named_list(&document, USERS, "the generated kubeconfig")?;
        let (Some(cluster), Some(user)) = (find(clusters, cluster_name), find(users, user_name))
        else {
            return Err(missing);
        };
        let bearer = user
            .get("user")
            .and_then(|user| user.get("token"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(Self {
            generated: kubeconfig.to_owned(),
            context_name: context_name.to_owned(),
            cluster_name: cluster_name.to_owned(),
            user_name: user_name.to_owned(),
            context: context.clone(),
            cluster: cluster.clone(),
            user: user.clone(),
            bearer,
        })
    }

    /// The kind, name and entry of each of the three entries.
    fn entries(&self) -> [(&'static str, &str, &Value); 3] {
        [
            (CLUSTERS, &self.cluster_name, &self.cluster),
            (USERS, &self.user_name, &self.user),
            (CONTEXTS, &self.context_name, &self.context),
        ]
    }
}

/// Returns the content of the kubeconfig `text` at `path` with the entries of
/// `identity`.
///
/// An entry of the same name with other content is replaced only with
/// `Overwrite::Force`.
/// A cluster or a user that another context uses is never replaced. The context
/// becomes the current context only in a file without any other context and
/// without a current context.
pub fn with_identity(
    text: &str,
    path: &Path,
    identity: &Identity,
    overwrite: Overwrite,
) -> Result<FileEdit, PlacementError> {
    let source_name = path.display().to_string();
    let document = parse(text, &source_name)?;
    let mut duplicated = false;
    let mut collisions = Vec::new();
    let mut all_current = true;
    for (kind, name, ours) in identity.entries() {
        let entries = named_list(&document, kind, &source_name)?;
        duplicated |= entries.iter().filter(|entry| has_name(entry, name)).count() > 1;
        match find(entries, name) {
            Some(found) if found == ours => {}
            Some(found) => {
                all_current = false;
                collisions.push((kind, found));
            }
            None => all_current = false,
        }
    }
    if all_current && !duplicated {
        return Ok(FileEdit::Unchanged);
    }
    for (kind, _) in &collisions {
        let (field, name, singular) = match *kind {
            CLUSTERS => ("cluster", &identity.cluster_name, "cluster"),
            USERS => ("user", &identity.user_name, "user"),
            _ => continue,
        };
        if referenced_by_other_context(&document, field, name, &identity.context_name)? {
            return Err(PlacementError::RealPrincipal {
                kind: singular,
                name: name.clone(),
                path: path.to_owned(),
            });
        }
    }
    if let Some((_, found)) = collisions.first()
        && overwrite == Overwrite::Refuse
    {
        let name = found
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&identity.context_name);
        return Err(PlacementError::ForeignKubeconfigEntry {
            name: name.to_owned(),
            path: path.to_owned(),
        });
    }
    let contexts = named_list(&document, CONTEXTS, &source_name)?;
    let fresh = contexts
        .iter()
        .all(|context| has_name(context, &identity.context_name))
        && !is_truthy(document.get(CURRENT_CONTEXT));

    let base = if text.trim().is_empty() {
        NEW_KUBECONFIG
    } else {
        text
    };
    let edited = editable(base, &source_name)?;
    let generated = editable(&identity.generated, "the generated kubeconfig")?;
    let root = edited
        .as_mapping()
        .ok_or_else(|| not_a_mapping(&source_name))?;
    for (key, value) in [("apiVersion", "v1"), ("kind", "Config")] {
        if !root.contains_key(key) {
            root.set(key, value);
        }
    }
    let generated_root = generated
        .as_mapping()
        .ok_or_else(|| not_a_mapping("the generated kubeconfig"))?;
    let generated_document = parse(&identity.generated, "the generated kubeconfig")?;
    for (kind, name, _) in identity.entries() {
        let index = named_list(&generated_document, kind, "the generated kubeconfig")?
            .iter()
            .position(|entry| has_name(entry, name));
        let entry = index
            .zip(generated_root.get_sequence(kind))
            .and_then(|(index, sequence)| sequence.get(index))
            .ok_or(PlacementError::InvalidGeneratedKubeconfig(
                "is missing its cluster or user entry",
            ))?;
        let existing = named_list(&document, kind, &source_name)?;
        match root.get_sequence(kind).filter(|_| !existing.is_empty()) {
            Some(sequence) => upsert(&sequence, existing, name, entry),
            None => {
                root.remove(kind);
                let sequence = Sequence::new();
                sequence.push(entry);
                root.set(kind, sequence);
            }
        }
    }
    if fresh {
        root.set(CURRENT_CONTEXT, identity.context_name.as_str());
    }
    Ok(FileEdit::Write(render(&edited)))
}

/// Returns the content of the kubeconfig `text` at `path` without the context
/// of `identity`, and without its cluster and user if no other context uses
/// them.
///
/// Only what is provably the honeytoken's goes: a context that points to other
/// entries, or a user with another bearer token, or without one, is kept. A user
/// that holds the bearer token and that no context uses is removed as well.
pub fn without_identity(
    text: &str,
    path: &Path,
    identity: &Identity,
) -> Result<RemoveDecision, PlacementError> {
    let source_name = path.display().to_string();
    let document = parse(text, &source_name)?;
    let contexts = named_list(&document, CONTEXTS, &source_name)?;
    let points_to_ours = |context: &Value| {
        context_field(context, "cluster") == Some(identity.cluster_name.as_str())
            && context_field(context, "user") == Some(identity.user_name.as_str())
    };
    let same_named: Vec<usize> = (0..contexts.len())
        .filter(|index| has_name(&contexts[*index], &identity.context_name))
        .collect();
    let ours: Vec<usize> = same_named
        .iter()
        .copied()
        .filter(|index| points_to_ours(&contexts[*index]))
        .collect();
    if !same_named.is_empty() && ours.is_empty() {
        return Ok(RemoveDecision::ForeignKept);
    }
    let existing_user = find(
        named_list(&document, USERS, &source_name)?,
        &identity.user_name,
    );
    let on_disk_bearer = existing_user
        .and_then(|user| user.get("user"))
        .and_then(|user| user.get("token"))
        .and_then(Value::as_str);
    if existing_user.is_some()
        && (identity.bearer.is_none() || on_disk_bearer != identity.bearer.as_deref())
    {
        return Ok(if ours.is_empty() {
            RemoveDecision::AlreadyAbsent
        } else {
            RemoveDecision::ForeignKept
        });
    }
    let user_still_bound = contexts
        .iter()
        .any(|context| context_field(context, "user") == Some(identity.user_name.as_str()));
    let orphan_of_ours = identity.bearer.is_some()
        && on_disk_bearer == identity.bearer.as_deref()
        && !user_still_bound;
    if ours.is_empty() && !orphan_of_ours {
        return Ok(RemoveDecision::AlreadyAbsent);
    }

    let edited = editable(text, &source_name)?;
    let root = edited
        .as_mapping()
        .ok_or_else(|| not_a_mapping(&source_name))?;
    if let Some(sequence) = root.get_sequence(CONTEXTS) {
        for index in ours.iter().rev() {
            sequence.remove(*index);
        }
    }
    let remaining: Vec<&Value> = (0..contexts.len())
        .filter(|index| !ours.contains(index))
        .map(|index| &contexts[index])
        .collect();
    for (kind, field, name) in [
        (CLUSTERS, "cluster", &identity.cluster_name),
        (USERS, "user", &identity.user_name),
    ] {
        if remaining
            .iter()
            .any(|context| context_field(context, field) == Some(name.as_str()))
        {
            continue;
        }
        let entries = named_list(&document, kind, &source_name)?;
        if let Some(sequence) = root.get_sequence(kind) {
            for index in (0..entries.len()).rev() {
                if has_name(&entries[index], name) {
                    sequence.remove(index);
                }
            }
        }
    }
    if document.get(CURRENT_CONTEXT).and_then(Value::as_str) == Some(identity.context_name.as_str())
    {
        root.remove(CURRENT_CONTEXT);
    }
    let remaining_text = render(&edited);
    if is_empty(&remaining_text, &source_name)? {
        Ok(RemoveDecision::Delete)
    } else {
        Ok(RemoveDecision::Write(remaining_text))
    }
}

/// Replaces the first entry named `name` with `entry` and removes later ones, or
/// appends `entry`.
fn upsert(sequence: &Sequence, existing: &[Value], name: &str, entry: YamlNode) {
    let Some(first) = existing.iter().position(|item| has_name(item, name)) else {
        sequence.push(entry);
        return;
    };
    sequence.set(first, entry);
    // kubectl uses the first entry of a name, so a later copy of the user would
    // keep an old bearer token in the file.
    for index in (first + 1..existing.len()).rev() {
        if has_name(&existing[index], name) {
            sequence.remove(index);
        }
    }
}

/// Returns whether a context other than `our_context` uses the cluster or user
/// `name`, read from `field` of the context.
fn referenced_by_other_context(
    document: &Value,
    field: &str,
    name: &str,
    our_context: &str,
) -> Result<bool, PlacementError> {
    let contexts = document
        .get(CONTEXTS)
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
        .unwrap_or_default();
    Ok(contexts
        .iter()
        .filter(|context| !has_name(context, our_context))
        .any(|context| context_field(context, field) == Some(name)))
}

/// Returns whether nothing of the user is left in the kubeconfig `text`: only
/// `apiVersion`, `kind` and empty values, and no comment.
fn is_empty(text: &str, source_name: &str) -> Result<bool, PlacementError> {
    let document = parse(text, source_name)?;
    let has_values = document.as_mapping().is_some_and(|mapping| {
        mapping
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), Some("apiVersion" | "kind")))
            .any(|(_, value)| is_truthy(Some(value)))
    });
    Ok(!has_values && !text.lines().any(|line| line.trim_start().starts_with('#')))
}

/// Returns whether `value` is set and not empty, as Python's `bool` would.
fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Sequence(items)) => !items.is_empty(),
        Some(Value::Mapping(mapping)) => !mapping.is_empty(),
        Some(Value::Tagged(tagged)) => is_truthy(Some(&tagged.value)),
    }
}

/// Parses the kubeconfig `text`, read from `source_name`. An empty text is empty.
fn parse(text: &str, source_name: &str) -> Result<Value, PlacementError> {
    if text.trim().is_empty() {
        return Ok(Value::Mapping(Mapping::new()));
    }
    let document: Value =
        serde_yaml_ng::from_str(text).map_err(|error| PlacementError::InvalidKubeconfig {
            source_name: source_name.to_owned(),
            location: match error.location() {
                Some(location) => {
                    format!("at line {}, column {}", location.line(), location.column())
                }
                None => "invalid YAML".to_owned(),
            },
        })?;
    match document {
        Value::Null => Ok(Value::Mapping(Mapping::new())),
        Value::Mapping(_) => Ok(document),
        _ => Err(not_a_mapping(source_name)),
    }
}

/// Parses `text` for editing.
fn editable(text: &str, source_name: &str) -> Result<Document, PlacementError> {
    Document::from_str(text).map_err(|_| PlacementError::InvalidKubeconfig {
        source_name: source_name.to_owned(),
        location: "invalid YAML".to_owned(),
    })
}

/// Returns the text of `document`, ending with a line break.
fn render(document: &Document) -> String {
    let mut text = document.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

/// Returns the list `key` of `document`. A missing or null list is empty.
fn named_list<'document>(
    document: &'document Value,
    key: &str,
    source_name: &str,
) -> Result<&'document [Value], PlacementError> {
    match document.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Sequence(items)) => Ok(items),
        Some(_) => Err(PlacementError::InvalidKubeconfig {
            source_name: source_name.to_owned(),
            location: format!("{key:?} is not a list"),
        }),
    }
}

/// Returns the first entry named `name`.
fn find<'document>(entries: &'document [Value], name: &str) -> Option<&'document Value> {
    entries.iter().find(|entry| has_name(entry, name))
}

fn has_name(entry: &Value, name: &str) -> bool {
    entry.get("name").and_then(Value::as_str) == Some(name)
}

/// Returns the field `field`, such as `cluster`, of the context entry `context`.
fn context_field<'document>(context: &'document Value, field: &str) -> Option<&'document str> {
    context.get("context")?.get(field)?.as_str()
}

fn not_a_mapping(source_name: &str) -> PlacementError {
    PlacementError::InvalidKubeconfig {
        source_name: source_name.to_owned(),
        location: "kubeconfig is not a mapping".to_owned(),
    }
}
