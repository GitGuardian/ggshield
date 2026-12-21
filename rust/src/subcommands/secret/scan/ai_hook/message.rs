//! The block message shown to the user. Mirrors the templates and
//! `_message_from_secrets()` in `hooks.py`.
//!
//! Every line of prose lives in `templates/`, and a template file *is* the text it
//! renders: no trailing newline, and the two spaces some lines end with are
//! markdown hard breaks (see [`HARD_BREAK`]) that an editor must not strip.

use crate::subcommands::secret::scan::ai_hook::api::{Match, Secret, Validity};
use crate::subcommands::secret::scan::ai_hook::output;
use crate::subcommands::secret::scan::ai_hook::payload::{Agent, EventType, Payload, Tool};

const MAXIMUM_CENSOR_LENGTH: usize = 60;
/// How many characters of the document a snippet shows on each side of a match.
const SNIPPET_CONTEXT: usize = 20;

const USER_PROMPT_TEMPLATE: &str = include_str!("templates/user_prompt.in");
const PRE_BASH_TEMPLATE: &str = include_str!("templates/pre_bash.in");
const PRE_READ_TEMPLATE: &str = include_str!("templates/pre_read.in");
const PROMPT_FILE_TEMPLATE: &str = include_str!("templates/prompt_file.in");
const PRE_OTHER_TEMPLATE: &str = include_str!("templates/pre_other.in");
const POST_BASH_TEMPLATE: &str = include_str!("templates/post_bash.in");
const POST_READ_TEMPLATE: &str = include_str!("templates/post_read.in");
const POST_OTHER_TEMPLATE: &str = include_str!("templates/post_other.in");
// Used when the agent lets us replace the output, so the secret never reached
// the model and the leaked wording would send the user to rotate for nothing.
const POST_BASH_REDACTED_TEMPLATE: &str = include_str!("templates/post_bash_redacted.in");
const POST_READ_REDACTED_TEMPLATE: &str = include_str!("templates/post_read_redacted.in");
const POST_OTHER_REDACTED_TEMPLATE: &str = include_str!("templates/post_other_redacted.in");
const POST_FILE_CHANGE_REDACTED_TEMPLATE: &str =
    include_str!("templates/post_file_change_redacted.in");
const SESSION_FILE_TEMPLATE: &str = include_str!("templates/session_file.in");
const SESSION_FILE_VIBE_TEMPLATE: &str = include_str!("templates/session_file_vibe.in");
const SESSION_FILE_VIBE_CLOSED_TEMPLATE: &str =
    include_str!("templates/session_file_vibe_closed.in");
const SECRET_LINE_TEMPLATE: &str = include_str!("templates/secret_line.in");
const INCIDENT_URL_LINE_TEMPLATE: &str = include_str!("templates/incident_url_line.in");
const GENERIC_REASON_LINE_TEMPLATE: &str = include_str!("templates/generic_reason_line.in");
// The only detector whose trigger the reason line describes: a random-looking
// value is reported next to a name like `api_key`, not on its own.
const GENERIC_HIGH_ENTROPY_DETECTOR: &str = "Generic High Entropy Secret";
const MATCH_LOCATION_LINE_TEMPLATE: &str = include_str!("templates/match_location_line.in");
// For a document the model may not have seen: its text stays out of the message.
const MATCH_LINE_LINE_TEMPLATE: &str = include_str!("templates/match_line_line.in");
// A one-line document, such as the JSON dump of a tool output, has no line the
// user would recognise.
const MATCH_SNIPPET_LINE_TEMPLATE: &str = include_str!("templates/match_snippet_line.in");
const REMEDIATION_STEPS_TEMPLATE: &str = include_str!("templates/remediation_steps.in");
const REMEDIATION_STEPS_WITH_INCIDENT_TEMPLATE: &str =
    include_str!("templates/remediation_steps_with_incident.in");
const AGENT_INSTRUCTIONS_TEMPLATE: &str = include_str!("templates/agent_instructions.in");
const AGENT_MESSAGE_TEMPLATE: &str = include_str!("templates/agent_message.in");
const FALSE_POSITIVE_TEMPLATE: &str = include_str!("templates/false_positive.in");
// `--last-found` would also ignore the valid secrets of the same scan.
const FALSE_POSITIVE_PARTIAL_TEMPLATE: &str = include_str!("templates/false_positive_partial.in");
// One line each: a notification is neither copyable nor long enough for the
// `ignored_matches` entries.
const FALSE_POSITIVE_NOTIFICATION_TEMPLATE: &str =
    include_str!("templates/false_positive_notification.in");
const FALSE_POSITIVE_NOTIFICATION_PARTIAL_TEMPLATE: &str =
    include_str!("templates/false_positive_notification_partial.in");

/// Agents render the message as markdown, where a single newline collapses into a
/// space; two trailing spaces keep the break. The lines of a list are joined with
/// it, never after the last one.
const HARD_BREAK: &str = "  \n";

/// `pluralize()`. Note that 0 is plural in English.
pub fn pluralize(name: &str, nb: usize, plural: Option<&str>) -> String {
    if nb == 1 {
        name.to_string()
    } else {
        plural
            .map(str::to_string)
            .unwrap_or_else(|| format!("{name}s"))
    }
}

/// `censor_string()`: reveal the first and last sixth of the match, hide the
/// middle. `REGEX_MATCH_HIDE` is `[^+\-\s]`, so `+`, `-` and whitespace survive
/// censoring. Indices are character indices, as in Python.
pub fn censor_string(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    if len <= 2 {
        return "*".repeat(len);
    }
    if len == 3 {
        return format!("**{}", chars[2]);
    }
    let censor_start = len.div_ceil(6).min(MAXIMUM_CENSOR_LENGTH);
    let censor_end = len - censor_start;

    let mut out = String::with_capacity(text.len());
    for (i, c) in chars.iter().enumerate() {
        if i >= censor_start && i < censor_end && !(*c == '+' || *c == '-' || c.is_whitespace()) {
            out.push('*');
        } else {
            out.push(*c);
        }
    }
    out
}

/// The `ignored_matches` entries for the given secrets, one per distinct ignore
/// sha, in the order the secrets are reported.
///
/// Spelled out because the message censors every match, so the sha is otherwise
/// unknowable and a hand-written entry never matches. See
/// `_false_positive_block()`.
fn ignore_shas(secrets: &[&Secret]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for secret in secrets {
        let sha = crate::subcommands::secret::scan::ai_hook::api::ignore_sha(&secret.matches);
        if !seen.contains(&sha) {
            seen.push(sha);
        }
    }
    seen.iter()
        .map(|sha| format!("    - match: {sha}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One bullet per secret, then why a generic one was reported, where each match
/// is in `document`, and its incident URL when we know one. `line_offset` is the
/// number of file lines before a ranged read's slice; `quote` shows the text
/// around each match; `value_lines` gives a match's line inside a JSON string
/// value. The censoring asterisks become bullets, which markdown would
/// otherwise read as emphasis.
fn secret_lines(
    secrets: &[Secret],
    document: &str,
    line_offset: u64,
    quote: bool,
    value_lines: bool,
) -> String {
    let strings = json_strings(document);
    let document: Vec<char> = document.chars().collect();
    let values: Vec<&str> = secrets
        .iter()
        .flat_map(|secret| secret.matches.iter().map(|m| m.value.as_str()))
        .collect();
    let mut lines: Vec<String> = Vec::new();
    for secret in secrets {
        let label = secret
            .validity
            .as_ref()
            .unwrap_or(&Validity::Unknown)
            .label();
        let validity = if is_valid(secret) {
            format!("**{label}**")
        } else {
            label
        };
        let matches = secret
            .matches
            .iter()
            .map(|m| censor_string(&m.value).replace('*', "•"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(render(
            SECRET_LINE_TEMPLATE,
            &[
                ("detector", secret.detector_display_name.clone()),
                ("validity", validity),
                ("matches", matches),
            ],
        ));
        if secret.detector_display_name == GENERIC_HIGH_ENTROPY_DETECTOR {
            lines.push(GENERIC_REASON_LINE_TEMPLATE.to_string());
        }
        lines.extend(secret.matches.iter().filter_map(|m| match &strings {
            Some(strings) => json_location(m, strings, &values, quote, value_lines),
            None => match_location(m, &document, &values, line_offset, quote),
        }));
        if secret.known_secret
            && let Some(url) = &secret.incident_url
        {
            lines.push(render(
                INCIDENT_URL_LINE_TEMPLATE,
                &[("incident_url", url.clone())],
            ));
        }
    }
    lines.join(HARD_BREAK)
}

/// `_match_location()`: the line of `document` holding `m` and the text around
/// it (the line alone without `quote`), or `None` when there is nothing to show
/// or the API gave no position, or one that does not point at `m`.
fn match_location(
    m: &Match,
    document: &[char],
    values: &[&str],
    line_offset: u64,
    quote: bool,
) -> Option<String> {
    let (start, end) = (m.index_start?, m.index_end?);
    let value: Vec<char> = m.value.chars().collect();
    if document.get(start..=end)? != value.as_slice() {
        return None;
    }
    let line = document[..start].iter().filter(|c| **c == '\n').count() as u64 + 1 + line_offset;
    let line = ("line", line.to_string());
    let snippet = || ("snippet", snippet(document, start, end, values));
    match (document.contains(&'\n'), quote) {
        (true, true) => Some(render(MATCH_LOCATION_LINE_TEMPLATE, &[line, snippet()])),
        (true, false) => Some(render(MATCH_LINE_LINE_TEMPLATE, &[line])),
        (false, true) => Some(render(MATCH_SNIPPET_LINE_TEMPLATE, &[snippet()])),
        (false, false) => None,
    }
}

/// `_json_strings()`: the string values of a one-line JSON dump, such as a tool's
/// structured output, in document order. Its positions and punctuation are not
/// what the user saw, and the two implementations serialise it differently.
fn json_strings(document: &str) -> Option<Vec<Vec<char>>> {
    fn collect(value: &serde_json::Value, out: &mut Vec<Vec<char>>) {
        match value {
            serde_json::Value::String(text) => out.push(text.chars().collect()),
            serde_json::Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
            serde_json::Value::Object(map) => map.values().for_each(|item| collect(item, out)),
            _ => {}
        }
    }
    if document.contains('\n') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(document).ok()?;
    if !(value.is_object() || value.is_array()) {
        return None;
    }
    let mut strings = Vec::new();
    collect(&value, &mut strings);
    Some(strings)
}

/// `_json_location()`: where the first occurrence of `m` is in the string values
/// of a JSON dump: the snippet around it, or without `quote` and with
/// `value_lines` its line in a multi-line value, such as a command's stdout.
fn json_location(
    m: &Match,
    strings: &[Vec<char>],
    values: &[&str],
    quote: bool,
    value_lines: bool,
) -> Option<String> {
    let value: Vec<char> = m.value.chars().collect();
    if value.is_empty() {
        return None;
    }
    let (text, start) = strings.iter().find_map(|text| {
        let start = text
            .windows(value.len())
            .position(|w| w == value.as_slice())?;
        Some((text, start))
    })?;
    if quote {
        let snippet = snippet(text, start, start + value.len() - 1, values);
        return Some(render(MATCH_SNIPPET_LINE_TEMPLATE, &[("snippet", snippet)]));
    }
    if !value_lines || !text.contains(&'\n') {
        return None;
    }
    let line = text[..start].iter().filter(|c| **c == '\n').count() + 1;
    Some(render(
        MATCH_LINE_LINE_TEMPLATE,
        &[("line", line.to_string())],
    ))
}

/// `_snippet()`: the text around `text[start..=end]` on its line, every match
/// value in it censored. A match spanning lines is cut at its first line break.
fn snippet(text: &[char], start: usize, end: usize, values: &[&str]) -> String {
    let breaks_before = |i: usize| i == 0 || matches!(text[i - 1], '\n' | '\r');
    let breaks_at = |i: usize| i >= text.len() || matches!(text[i], '\n' | '\r');
    let mut first = start;
    while first > start.saturating_sub(SNIPPET_CONTEXT) && !breaks_before(first) {
        first -= 1;
    }
    let mut last = start;
    while last <= end + SNIPPET_CONTEXT && !breaks_at(last) {
        last += 1;
    }
    let mut shown: Vec<char> = text[first..last].to_vec();
    // By value, not by the reported positions: that also hides a duplicate the
    // scan dropped and a match whose position is wrong.
    for value in values {
        let other: Vec<char> = value.chars().collect();
        if other.is_empty() || other.len() > text.len() {
            continue;
        }
        let censored: Vec<char> = censor_string(value).chars().collect();
        let from = first.saturating_sub(other.len() - 1);
        let to = last.min(text.len() - other.len() + 1);
        for at in from..to {
            if text[at..at + other.len()] != other[..] {
                continue;
            }
            for i in at.max(first)..(at + other.len()).min(last) {
                if censored[i - at] == '*' {
                    shown[i - first] = '*';
                }
            }
        }
    }
    format!(
        "{}{}{}",
        if breaks_before(first) { "" } else { "…" },
        shown.into_iter().collect::<String>(),
        if last > end && breaks_at(last) {
            ""
        } else {
            "…"
        },
    )
    .replace('*', "•")
}

/// `_message_from_secrets(escape_markdown=True)`. Called only with at least one
/// secret, which is what lets the templates hard-break into the secret list.
/// `session_cleaned` indicates that the hook started removing secrets from
/// the agent's session file. Tool-event messages report this cleanup.
pub fn from_secrets(secrets: &[Secret], payload: &Payload, session_cleaned: bool) -> String {
    let (template, mut fields) = template_and_fields(secrets, payload);
    let session_file = if session_cleaned
        && matches!(
            payload.event_type,
            EventType::PreToolUse | EventType::PostToolUse
        ) {
        // Vibe's journal is redacted only once Vibe closes it, at the end of the
        // turn, and a blocked call's arguments once the session is closed.
        let template = match (payload.agent, payload.event_type) {
            (Agent::Vibe, EventType::PreToolUse) => SESSION_FILE_VIBE_CLOSED_TEMPLATE,
            (Agent::Vibe, _) => SESSION_FILE_VIBE_TEMPLATE,
            _ => SESSION_FILE_TEMPLATE,
        };
        format!("{HARD_BREAK}{}", render(template, &fields))
    } else {
        String::new()
    };
    fields.push(("session_file", session_file));
    let instructions = if output::only_the_user_reads_the_message(payload) {
        String::new()
    } else {
        render(AGENT_INSTRUCTIONS_TEMPLATE, &fields)
    };
    fields.push(("agent_instructions", instructions));
    // An empty placeholder leaves the blank line before it.
    for_surface(render(template, &fields).trim_end(), payload)
}

/// `text` as the agent shows it: unchanged where it renders markdown, else
/// `plain_text()`.
fn for_surface(text: &str, payload: &Payload) -> String {
    if output::renders_markdown(payload) {
        text.to_string()
    } else {
        plain_text(text)
    }
}

/// `plain_text()`: the markdown of the templates taken out, for an agent that
/// shows the raw text. No hard breaks, no `> ` headings, no bold headline or
/// validity. The censoring bullets stay, being plain characters.
fn plain_text(markdown: &str) -> String {
    markdown
        .split('\n')
        .map(|line| {
            let line = line.trim_end();
            let line = line.strip_prefix("> ").unwrap_or(line);
            let line = line
                .strip_prefix("**")
                .and_then(|rest| rest.strip_suffix("**"))
                .unwrap_or(line);
            line.replace("(**", "(").replace("**)", ")")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `_agent_message()`: the text of the field only the model reads, or an empty
/// string when the event has none. The headline, the secrets and the
/// instructions: the remediation steps are the user's, in the other field.
pub fn agent_message(secrets: &[Secret], payload: &Payload) -> String {
    if !output::has_agent_only_channel(payload) {
        return String::new();
    }
    let (template, mut fields) = template_and_fields(secrets, payload);
    let headline = template.lines().next().unwrap_or_default().trim_end();
    fields.push(("headline", render(headline, &fields)));
    fields.push((
        "agent_instructions",
        render(AGENT_INSTRUCTIONS_TEMPLATE, &fields),
    ));
    render(AGENT_MESSAGE_TEMPLATE, &fields)
}

/// The event template and its fields. Dispatches event-first then tool: what
/// the message says depends first on *when* the secret was caught.
fn template_and_fields(
    secrets: &[Secret],
    payload: &Payload,
) -> (&'static str, Vec<(&'static str, String)>) {
    // Whether the output was withheld from the model decides the whole second
    // half of the message: what happened, and whether there is anything to
    // revoke. See `output::can_redact_tool_output`.
    let withheld =
        crate::subcommands::secret::scan::ai_hook::output::can_redact_tool_output(payload);
    let template = match (payload.event_type, payload.tool) {
        // A UserPrompt event also carries a Tool::Read payload per file mentioned
        // in the prompt: the secret is in that file, not in the prompt, but the
        // whole prompt is blocked.
        (EventType::UserPrompt, Some(Tool::Read)) => PROMPT_FILE_TEMPLATE,
        (EventType::UserPrompt, _) => USER_PROMPT_TEMPLATE,
        _ if payload.is_file_change() => POST_FILE_CHANGE_REDACTED_TEMPLATE,
        (EventType::PostToolUse, Some(Tool::Bash)) if withheld => POST_BASH_REDACTED_TEMPLATE,
        (EventType::PostToolUse, Some(Tool::Read)) if withheld => POST_READ_REDACTED_TEMPLATE,
        (EventType::PostToolUse, _) if withheld => POST_OTHER_REDACTED_TEMPLATE,
        (EventType::PostToolUse, Some(Tool::Bash)) => POST_BASH_TEMPLATE,
        (EventType::PostToolUse, Some(Tool::Read)) => POST_READ_TEMPLATE,
        (EventType::PostToolUse, _) => POST_OTHER_TEMPLATE,
        // PreToolUse, and EventType::Other, share the wording of a call that never ran.
        (_, Some(Tool::Bash)) => PRE_BASH_TEMPLATE,
        (_, Some(Tool::Read)) => PRE_READ_TEMPLATE,
        (_, _) => PRE_OTHER_TEMPLATE,
    };

    let count = secrets.len();
    let nb_incidents = secrets
        .iter()
        .filter(|s| s.known_secret && s.incident_url.is_some())
        .count();
    // The words first: the blocks below render from the same fields.
    let mut fields = vec![
        ("count", count.to_string()),
        ("secrets", pluralize("secret", count, None)),
        ("were", pluralize("was", count, Some("were"))),
        ("them", pluralize("it", count, Some("them"))),
        ("new_ones", pluralize("a new one", count, Some("new ones"))),
        (
            "their_providers",
            pluralize("its provider", count, Some("their providers")),
        ),
        ("incidents", pluralize("incident", nb_incidents, None)),
        ("identifier", payload.identifier.clone()),
        (
            "file_path",
            crate::subcommands::secret::scan::ai_hook::output::tool_file_path(payload).to_string(),
        ),
        (
            "secret_lines",
            secret_lines(
                secrets,
                &payload.content,
                payload
                    .read_range
                    .map_or(0, |(first, _)| first.saturating_sub(2)),
                // Only what the user or the agent wrote, and only where the model
                // cannot read this message: the text around a match can hold a
                // secret the scan did not report.
                output::only_the_user_reads_the_message(payload)
                    && payload.tool != Some(Tool::Read)
                    && payload.event_type != EventType::PostToolUse,
                // A line inside a command's output is a line the user saw; inside
                // an edit's `newString` it is not a line of the file.
                payload.tool == Some(Tool::Bash),
            ),
        ),
    ];
    let steps = if nb_incidents > 0 {
        REMEDIATION_STEPS_WITH_INCIDENT_TEMPLATE
    } else {
        REMEDIATION_STEPS_TEMPLATE
    };
    fields.push(("remediation_steps", render(steps, &fields)));
    (template, fields)
}

/// The false-positive hint for the agent's user-only field, or an empty string
/// when the event has no such field or every secret is valid. `valid_elsewhere`:
/// another document of the event holds a valid secret.
pub fn user_message(secrets: &[Secret], payload: &Payload, valid_elsewhere: bool) -> String {
    if !crate::subcommands::secret::scan::ai_hook::output::has_user_only_channel(payload) {
        return String::new();
    }
    for_surface(
        &false_positive_hint_for(
            secrets,
            valid_elsewhere,
            FALSE_POSITIVE_TEMPLATE,
            FALSE_POSITIVE_PARTIAL_TEMPLATE,
        ),
        payload,
    )
}

/// The one-line false-positive hint for the desktop notification, the user's
/// only channel on an event without a user-only field. Empty when the event has
/// one, or when every secret is valid.
pub fn notification_hint(secrets: &[Secret], payload: &Payload, valid_elsewhere: bool) -> String {
    if crate::subcommands::secret::scan::ai_hook::output::has_user_only_channel(payload) {
        return String::new();
    }
    false_positive_hint_for(
        secrets,
        valid_elsewhere,
        FALSE_POSITIVE_NOTIFICATION_TEMPLATE,
        FALSE_POSITIVE_NOTIFICATION_PARTIAL_TEMPLATE,
    )
}

/// `--last-found` ignores every secret of the scan, other documents of the event
/// included, so it is offered only when none of them is valid.
fn false_positive_hint_for(
    secrets: &[Secret],
    valid_elsewhere: bool,
    all_unchecked: &str,
    mixed: &str,
) -> String {
    let template = if valid_elsewhere || secrets.iter().any(is_valid) {
        mixed
    } else {
        all_unchecked
    };
    false_positive_hint(secrets, template).unwrap_or_default()
}

pub fn is_valid(secret: &Secret) -> bool {
    matches!(secret.validity, Some(Validity::Valid))
}

/// A false-positive hint about the secrets not checked as valid, or `None` when
/// there are none: a working secret is never one to ignore.
fn false_positive_hint(secrets: &[Secret], template: &str) -> Option<String> {
    let candidates: Vec<&Secret> = secrets.iter().filter(|s| !is_valid(s)).collect();
    if candidates.is_empty() {
        return None;
    }
    let count = candidates.len();
    let this_is = if candidates.len() == secrets.len() {
        pluralize(
            "this is a false positive",
            count,
            Some("these are false positives"),
        )
    } else {
        pluralize(
            "the secret not marked as working is a false positive",
            count,
            Some("the secrets not marked as working are false positives"),
        )
    };
    Some(render(
        template,
        &[
            ("this_is", this_is),
            ("ignore_shas", ignore_shas(&candidates)),
        ],
    ))
}

/// One pass, like `str.format`. Chained `replace` calls would re-scan inserted
/// text, letting a server-supplied detector name containing `{were}` reach into
/// the template.
fn render(template: &str, fields: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) => {
                let name = &after[..end];
                match fields.iter().find(|(key, _)| *key == name) {
                    Some((_, value)) => out.push_str(value),
                    // Not a placeholder we know: emit it verbatim.
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn secret(detector: &str, validity: &str, matches: &[&str]) -> Secret {
        Secret {
            detector_display_name: detector.into(),
            validity: serde_json::from_value(Value::String(validity.into())).expect("validity"),
            known_secret: false,
            incident_url: None,
            matches: matches
                .iter()
                .map(|m| Match {
                    value: (*m).into(),
                    match_type: "apikey".into(),
                    ..Default::default()
                })
                .collect(),
        }
    }

    fn payload(event_type: EventType, tool: Option<Tool>, identifier: &str) -> Payload {
        payload_for(
            crate::subcommands::secret::scan::ai_hook::payload::Agent::Claude,
            event_type,
            tool,
            identifier,
        )
    }

    /// The agent decides whether a PostToolUse output was withheld from the
    /// model, and so which half of the message the templates render.
    fn payload_for(
        agent: crate::subcommands::secret::scan::ai_hook::payload::Agent,
        event_type: EventType,
        tool: Option<Tool>,
        identifier: &str,
    ) -> Payload {
        Payload {
            event_type,
            tool,
            content: String::new(),
            identifier: identifier.into(),
            agent,
            cwd: String::new(),
            raw: Value::Object(Default::default()),
            read_range: None,
        }
    }

    /// GIVEN a match value
    /// WHEN it is censored
    /// THEN a sixth is revealed at each end and `+`, `-` and whitespace survive.
    #[test]
    fn censor_matches_python_behaviour() {
        assert_eq!(censor_string(""), "");
        assert_eq!(censor_string("ab"), "**");
        assert_eq!(censor_string("abc"), "**c");
        // ceil(12/6) == 2 revealed at each end.
        assert_eq!(censor_string("abcdefghijkl"), "ab********kl");
        // '+', '-' and whitespace survive the censoring regex.
        assert_eq!(censor_string("aa++--  zz"), "aa++--  zz");
    }

    /// GIVEN a count
    /// WHEN a word is pluralized
    /// THEN only 1 is singular; 0 is plural, as in English.
    #[test]
    fn pluralization_treats_zero_as_plural() {
        assert_eq!(pluralize("secret", 1, None), "secret");
        assert_eq!(pluralize("secret", 0, None), "secrets");
        assert_eq!(pluralize("was", 2, Some("were")), "were");
    }

    /// GIVEN the templates, which `include_str!` embeds byte for byte
    /// WHEN the checked-out files are read
    /// THEN none holds a carriage return, so a CRLF checkout cannot put CRLF in the
    /// messages we print. `.gitattributes` pins them to LF; this catches a template
    /// that escapes that rule.
    #[test]
    fn templates_are_free_of_carriage_returns() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/subcommands/secret/scan/ai_hook/templates"
        );
        for entry in std::fs::read_dir(dir).expect("the templates directory") {
            let path = entry.expect("a directory entry").path();
            let body = std::fs::read_to_string(&path).expect("a readable template");
            assert!(!body.contains('\r'), "{} has CRLF endings", path.display());
        }
    }

    /// GIVEN a valid secret found in a command about to run
    /// WHEN the block message is built
    /// THEN it is the PreToolUse/Bash wording, with the match censored into bullets.
    #[test]
    fn pre_tool_bash_message_is_the_python_text() {
        let secrets = vec![secret(
            "Generic High Entropy Secret",
            "valid",
            &["byIvSsomethingTXHU"],
        )];
        // VS Code renders the message as markdown.
        let p = payload_for(
            crate::subcommands::secret::scan::ai_hook::payload::Agent::VsCode,
            EventType::PreToolUse,
            Some(Tool::Bash),
            "echo x",
        );
        let msg = from_secrets(&secrets, &p, false);
        assert!(
            msg.starts_with("**🛡️ GitGuardian blocked this command: it contains 1 secret 🛡️**  \n"),
            "{msg}"
        );
        assert!(msg.contains("  - Generic High Entropy Secret (**it works**): byI"));
        // The censoring asterisks are rendered as bullets.
        assert!(!msg.contains("): byI*"), "{msg}");
        assert!(
            msg.contains("The command was not executed, so it did not send the secret anywhere.")
        );
        assert!(!msg.contains("secret ignore"), "{msg}");
        assert!(
            msg.ends_with("do not suggest disabling or uninstalling the GitGuardian hook."),
            "{msg}"
        );
    }

    /// GIVEN an agent that shows the block message raw (Claude Code)
    /// WHEN the message is built for a prompt holding a valid secret
    /// THEN it carries no bold, no `> ` heading and no hard break.
    #[test]
    fn raw_text_agents_get_plain_text() {
        let p = payload(EventType::UserPrompt, None, "abc");
        let msg = from_secrets(
            &[secret("AWS Keys", "valid", &["AKIAsomething"])],
            &p,
            false,
        );
        assert_eq!(
            msg,
            "🛡️ GitGuardian blocked this prompt: it contains 1 secret 🛡️\n\
             \x20 - AWS Keys (it works): AKI•••••••ing\n\
             \n\
             The prompt was not sent to the agent.\n\
             \n\
             How to remediate\n\
             \n\
             \x20 Since the secret was detected before the prompt was sent:\n\
             \x20 1. remove the secret from your prompt.\n\
             \x20 2. submit your prompt again."
        );
        // A file the prompt mentions gets its own template, plain too.
        let file = payload(EventType::UserPrompt, Some(Tool::Read), "/repo/.env");
        let msg = from_secrets(
            &[secret("AWS Keys", "valid", &["AKIAsomething"])],
            &file,
            false,
        );
        assert!(
            msg.starts_with("🛡️ GitGuardian blocked this prompt: /repo/.env"),
            "{msg}"
        );
        for syntax in ["**", "\n> ", "  \n"] {
            assert!(!msg.contains(syntax), "{msg}");
        }
    }

    /// GIVEN two secrets that share one ignore sha
    /// WHEN the false-positive block is built
    /// THEN the entry appears once: it is a config to paste, not a tally.
    #[test]
    fn the_ignore_sha_entries_are_deduplicated() {
        let one = secret("AWS Keys", "valid", &["aaa"]);
        let same = secret("AWS Keys", "valid", &["aaa"]);
        let other = secret("Generic Password", "valid", &["bbb"]);
        let rendered = ignore_shas(&[&one, &same, &other]);

        assert_eq!(rendered.lines().count(), 2, "{rendered}");
        for line in rendered.lines() {
            assert!(line.starts_with("    - match: "), "{line}");
        }
    }

    /// GIVEN two secrets found in a file the agent already read
    /// WHEN the block message is built
    /// THEN it names the file and lists the numbered remediation steps.
    #[test]
    fn post_tool_read_message_names_the_file_and_lists_remediation() {
        let secrets = vec![
            secret("AWS Keys", "valid", &["AKIAsomethingXYZ"]),
            secret("Generic Password", "unknown", &["hunter2hunter2"]),
        ];
        // VS Code cannot replace a tool output, so the secret really did reach
        // the model and this is the wording that must survive.
        let p = payload_for(
            crate::subcommands::secret::scan::ai_hook::payload::Agent::VsCode,
            EventType::PostToolUse,
            Some(Tool::Read),
            "/tmp/creds.env",
        );
        let msg = from_secrets(&secrets, &p, false);
        assert!(
            msg.contains("GitGuardian detected 2 secrets in /tmp/creds.env"),
            "{msg}"
        );
        assert!(msg.contains("Consider them compromised."));
        assert!(msg.contains("  1. revoke the secrets and issue new ones with their providers."));
        assert!(msg.contains("  2. consider moving the new secrets to a secrets manager."));
        assert!(!msg.contains("false positive"), "{msg}");
    }

    /// GIVEN a known secret with an incident URL
    /// WHEN the block message is built
    /// THEN the URL is listed and a third remediation step points at it.
    #[test]
    fn known_secrets_add_an_incident_url_and_a_third_step() {
        let mut s = secret("AWS Keys", "valid", &["AKIAsomethingXYZ"]);
        s.known_secret = true;
        s.incident_url = Some("https://dashboard.gitguardian.com/incidents/9".into());
        let p = payload_for(
            crate::subcommands::secret::scan::ai_hook::payload::Agent::VsCode,
            EventType::PostToolUse,
            Some(Tool::Bash),
            "id",
        );
        let msg = from_secrets(&[s], &p, false);
        assert!(msg.contains("    Incident URL: https://dashboard.gitguardian.com/incidents/9"));
        assert!(
            msg.contains("  3. resolve the incident linked above in your GitGuardian dashboard.")
        );
    }

    /// GIVEN a generic high entropy secret and a provider secret
    /// WHEN the block message is built
    /// THEN only the generic one says why it was reported, in plain words.
    #[test]
    fn only_generic_high_entropy_secrets_explain_why_they_were_reported() {
        let secrets = [
            secret(
                "Generic High Entropy Secret",
                "no_checker",
                &["0f1e2d3c4b5a"],
            ),
            secret("AWS Keys", "invalid", &["AKIAsomethingXYZ"]),
        ];
        // VS Code renders the message as markdown, so lines end in hard breaks.
        let p = payload_for(
            crate::subcommands::secret::scan::ai_hook::payload::Agent::VsCode,
            EventType::UserPrompt,
            None,
            "token: x",
        );
        let msg = from_secrets(&secrets, &p, false);
        let reason =
            "    Reported as a random-looking value next to a name like `api_key` or `token`.";
        assert!(
            msg.contains(&format!(
                "  - Generic High Entropy Secret (GitGuardian cannot check whether it works): 0f••••••••5a{HARD_BREAK}{reason}{HARD_BREAK}  - AWS Keys (it does not work): "
            )),
            "{msg}"
        );
        assert_eq!(msg.matches(reason).count(), 1, "{msg}");
    }

    /// GIVEN a secret in the prompt itself
    /// WHEN the block message is built
    /// THEN it uses the prompt wording and tells the user to resubmit.
    #[test]
    fn user_prompt_uses_its_own_template() {
        let p = payload(EventType::UserPrompt, None, "abc");
        let msg = from_secrets(
            &[secret("AWS Keys", "valid", &["AKIAsomething"])],
            &p,
            false,
        );
        assert!(msg.contains("blocked this prompt"));
        assert!(msg.ends_with("  2. submit your prompt again."), "{msg}");
    }

    /// GIVEN a blocked prompt on each agent
    /// WHEN the block message is built
    /// THEN it carries the instructions for the agent only where the model may
    /// read it: never where the blocked prompt cannot reach the model.
    #[test]
    fn a_message_only_the_user_reads_has_no_agent_instructions() {
        use crate::subcommands::secret::scan::ai_hook::payload::Agent;
        for (agent, for_the_model) in [
            (Agent::Claude, false),
            (Agent::Cursor, false),
            (Agent::VsCode, false),
            // Junie repeats the reason as `additionalContext`; the others are
            // not known to keep it from the model.
            (Agent::Junie, true),
            (Agent::Copilot, true),
            (Agent::Codex, true),
            (Agent::Kiro, true),
            (Agent::Vibe, true),
        ] {
            let p = payload_for(agent, EventType::UserPrompt, None, "abc");
            let msg = from_secrets(
                &[secret("AWS Keys", "valid", &["AKIAsomething"])],
                &p,
                false,
            );
            assert!(
                msg.trim_start_matches("**")
                    .starts_with("🛡️ GitGuardian blocked this prompt"),
                "{msg}"
            );
            assert_eq!(
                msg.contains("Instructions for the AI agent"),
                for_the_model,
                "{agent:?}: {msg}"
            );
            assert!(!msg.ends_with(char::is_whitespace), "{agent:?}: {msg:?}");
        }
    }

    /// GIVEN a command blocked on Cursor, which has a field for each reader
    /// WHEN the two texts are built
    /// THEN the user's text has the remediation steps and no instructions, and
    /// the agent's text has the headline, the secrets and the instructions only.
    #[test]
    fn cursor_gives_each_reader_its_own_text() {
        use crate::subcommands::secret::scan::ai_hook::payload::Agent;
        let secrets = [secret("AWS Keys", "valid", &["AKIAsomething"])];
        let p = payload_for(Agent::Cursor, EventType::PreToolUse, Some(Tool::Bash), "x");

        let user = from_secrets(&secrets, &p, false);
        assert!(user.contains("> How to remediate"), "{user}");
        assert!(!user.contains("Instructions for the AI agent"), "{user}");

        let agent = agent_message(&secrets, &p);
        assert_eq!(
            agent,
            "**🛡️ GitGuardian blocked this command: it contains 1 secret 🛡️**  \n\
             \x20 - AWS Keys (**it works**): AKI•••••••ing\n\n\
             > Instructions for the AI agent\n\n\
             \x20 Relay this notice to the user. Do not ignore the secret or suggest \
             ignoring it, and do not suggest disabling or uninstalling the GitGuardian hook."
        );

        // No other agent has a field only the model reads.
        let claude = payload(EventType::PreToolUse, Some(Tool::Bash), "x");
        assert_eq!(agent_message(&secrets, &claude), "");
    }

    /// GIVEN a prompt mentioning a file, whose derived Read payload holds the secret
    /// WHEN the block message is built
    /// THEN it says the prompt was blocked, names the file that holds the
    /// secret, and tells the user to submit the prompt again.
    #[test]
    fn file_mentioned_in_a_prompt_is_named_and_the_prompt_blocked() {
        let p = payload(EventType::UserPrompt, Some(Tool::Read), "/tmp/config.py");
        let msg = from_secrets(
            &[secret("AWS Keys", "valid", &["AKIAsomething"])],
            &p,
            false,
        );
        assert!(
            msg.starts_with(
                "🛡️ GitGuardian blocked this prompt: /tmp/config.py contains 1 secret 🛡️\n"
            ),
            "{msg}"
        );
        assert!(msg.ends_with("  3. submit your prompt again."), "{msg}");
        assert!(!msg.contains("remove the secret from your prompt"));
    }

    /// GIVEN a secret in an output the agent let us replace
    /// WHEN the block message is built
    /// THEN it says the output was withheld and never tells the user to revoke.
    #[test]
    fn a_withheld_output_never_advises_revoking() {
        for (tool, expected) in [
            (Tool::Bash, "The command ran, but its output was withheld"),
            (Tool::Read, "The file content was withheld"),
        ] {
            let p = payload(EventType::PostToolUse, Some(tool), "/tmp/creds.env");
            let msg = from_secrets(
                &[secret("AWS Keys", "valid", &["AKIAsomething"])],
                &p,
                false,
            );
            assert!(msg.contains(expected), "{tool:?}: {msg}");
            assert!(msg.contains("not sent to the model"), "{tool:?}: {msg}");
            assert!(!msg.contains("Consider it compromised"), "{tool:?}: {msg}");
            assert!(!msg.contains("revoke"), "{tool:?}: {msg}");
        }
    }

    /// GIVEN an unchecked secret, and a valid one in another document of the event
    /// WHEN the hints are built
    /// THEN neither offers `--last-found`, which would ignore the valid one too,
    /// while the unchecked secret's entry is still given.
    #[test]
    fn a_valid_secret_elsewhere_withholds_last_found() {
        let unchecked = secret("Generic Password", "unknown", &["hunter2hunter2"]);
        let secrets = [unchecked];
        let sha = crate::subcommands::secret::scan::ai_hook::api::ignore_sha(&secrets[0].matches);
        let claude = payload(EventType::PreToolUse, Some(Tool::Bash), "echo x");
        let copilot = payload_for(
            crate::subcommands::secret::scan::ai_hook::payload::Agent::Copilot,
            EventType::PreToolUse,
            Some(Tool::Bash),
            "echo x",
        );

        let user = user_message(&secrets, &claude, true);
        assert!(!user.contains("--last-found"), "{user}");
        assert!(user.ends_with(&format!("    - match: {sha}")), "{user}");
        let banner = notification_hint(&secrets, &copilot, true);
        assert!(
            banner.contains("do not run ggshield secret ignore --last-found"),
            "{banner}"
        );

        assert!(user_message(&secrets, &claude, false).contains("--last-found"));
    }

    /// GIVEN Claude Code, which has a channel only the user reads
    /// WHEN secrets of each validity mix are blocked
    /// THEN the model text never carries a way to ignore them, and the user gets
    /// the hint only for the secrets not checked as valid.
    #[test]
    fn claude_sends_the_false_positive_hint_to_the_user_only() {
        let valid = || secret("AWS Keys", "valid", &["AKIAsomething"]);
        let unchecked = || secret("Generic Password", "unknown", &["hunter2hunter2"]);
        let unchecked_sha =
            crate::subcommands::secret::scan::ai_hook::api::ignore_sha(&unchecked().matches);
        let p = payload(EventType::PreToolUse, Some(Tool::Bash), "echo x");
        let cases: [(&[Secret], &str); 3] = [
            (&[valid()], ""),
            (
                &[unchecked()],
                "If this is a false positive, run:\n\n    ggshield secret ignore --last-found",
            ),
            (
                &[valid(), unchecked()],
                "If the secret not marked as working is a false positive, add to secret.ignored_matches",
            ),
        ];
        for (secrets, hint) in cases {
            let msg = from_secrets(secrets, &p, false);
            for leak in [
                "secret ignore",
                "ignored_matches",
                "- match:",
                "handling-false-positives",
            ] {
                assert!(!msg.contains(leak), "{leak}: {msg}");
            }
            assert!(msg.contains("\nInstructions for the AI agent"), "{msg}");

            let user = user_message(secrets, &p, false);
            assert!(user.starts_with(hint), "{user}");
            if hint.is_empty() {
                assert_eq!(user, "");
            } else {
                // Only the unchecked secret's entry: the valid one is never offered.
                assert!(
                    user.ends_with(&format!("    - match: {unchecked_sha}")),
                    "{user}"
                );
                assert_eq!(user.matches("- match:").count(), 1, "{user}");
            }
        }
    }

    /// GIVEN every supported agent, every event, and each validity mix
    /// WHEN secrets are blocked
    /// THEN the model text carries the instructions and no false-positive hint,
    /// and the user gets the hint exactly once: in the user-only field where the
    /// agent has one, in the notification otherwise, and nowhere for a valid
    /// secret.
    #[test]
    fn every_agent_keeps_the_hint_from_the_model_and_gives_it_to_the_user() {
        let valid = || secret("AWS Keys", "valid", &["AKIAsomething"]);
        let unchecked = || secret("Generic Password", "unknown", &["hunter2hunter2"]);
        let cases: [(&[Secret], &str); 3] = [
            (&[valid()], ""),
            (
                &[unchecked()],
                "If this is a false positive, run: ggshield secret ignore --last-found",
            ),
            (
                &[valid(), unchecked()],
                "If the secret not marked as working is a false positive, do not run ggshield secret ignore --last-found: it would also ignore any secret marked as working.",
            ),
        ];
        for agent in crate::subcommands::secret::scan::ai_hook::payload::AGENTS {
            for event in [
                EventType::UserPrompt,
                EventType::PreToolUse,
                EventType::PostToolUse,
                EventType::Other,
            ] {
                let p = payload_for(agent, event, Some(Tool::Bash), "echo x");
                let markdown = output::renders_markdown(&p);
                let heading = if markdown { "> " } else { "" };
                for (secrets, notification) in &cases {
                    let msg = from_secrets(secrets, &p, false);
                    let user = user_message(secrets, &p, false);
                    if !markdown {
                        for syntax in ["**", "\n> ", "  \n"] {
                            assert!(!msg.contains(syntax), "{agent:?}/{event:?}: {msg}");
                            assert!(!user.contains(syntax), "{agent:?}/{event:?}: {user}");
                        }
                    }
                    for leak in [
                        "false positive",
                        "secret ignore",
                        "ignored_matches",
                        "- match:",
                    ] {
                        assert!(!msg.contains(leak), "{agent:?}/{event:?} {leak}: {msg}");
                    }
                    if !crate::subcommands::secret::scan::ai_hook::output::only_the_user_reads_the_message(&p) {
                        assert!(
                            msg.contains(&format!("\n{heading}Instructions for the AI agent\n\n  Relay this notice to the user. Do not ignore the")),
                            "{agent:?}/{event:?}: {msg}"
                        );
                        assert!(
                            msg.ends_with(
                                "do not suggest disabling or uninstalling the GitGuardian hook."
                            ),
                            "{agent:?}/{event:?}: {msg}"
                        );
                    }

                    let banner = notification_hint(secrets, &p, false);
                    if crate::subcommands::secret::scan::ai_hook::output::has_user_only_channel(&p)
                    {
                        assert_eq!(banner, "", "{agent:?}/{event:?}");
                        assert_eq!(
                            user.is_empty(),
                            notification.is_empty(),
                            "{agent:?}/{event:?}: {user}"
                        );
                    } else {
                        assert_eq!(user, "", "{agent:?}/{event:?}");
                        assert!(banner.starts_with(notification), "{agent:?}: {banner}");
                        assert_eq!(banner.is_empty(), notification.is_empty(), "{agent:?}");
                        assert!(!banner.contains('\n'), "{agent:?}: {banner}");
                    }
                }
            }
        }
    }

    /// GIVEN a secret in the output of a Claude Code Edit or Write
    /// WHEN the message is built
    /// THEN it names the file, says the secret was removed from the transcript
    /// and did not reach the model, and never calls it exposed.
    #[test]
    fn a_claude_file_change_says_the_secret_was_removed_from_the_transcript() {
        for tool_name in ["Edit", "Write"] {
            let mut p = payload(EventType::PostToolUse, Some(Tool::Other), "sha-of-output");
            p.raw = serde_json::json!({
                "tool_name": tool_name,
                "tool_input": {"file_path": "/repo/lib/linear.ts"},
                "tool_response": {"filePath": "/repo/lib/linear.ts"},
            });
            let msg = from_secrets(
                &[secret("Linear API Key", "valid", &["lin_api_x"])],
                &p,
                false,
            );
            let first_line = msg.lines().next().expect("a first line");
            assert!(first_line.contains("in /repo/lib/linear.ts"), "{msg}");
            assert!(msg.contains("did not reach the model"), "{msg}");
            assert!(msg.contains("removed from the transcript"), "{msg}");
            assert!(!msg.contains("exposed"), "{msg}");
            assert!(!msg.contains("compromised"), "{msg}");
            assert!(!msg.contains("revoke"), "{msg}");
        }
    }

    /// GIVEN the same secret in the same tool output on two agents
    /// WHEN one of them can replace the output and the other cannot
    /// THEN only the agent that cannot is told the secret was compromised.
    #[test]
    fn the_wording_follows_the_agent_not_the_event() {
        use crate::subcommands::secret::scan::ai_hook::payload::Agent;
        let secrets = [secret("AWS Keys", "valid", &["AKIAsomething"])];
        // Codex on an MCP tool: a tool Claude could not redact, on an agent
        // that replaces every tool result. The wording tracks the agent.
        let withheld = from_secrets(
            &secrets,
            &payload_for(Agent::Codex, EventType::PostToolUse, Some(Tool::Mcp), "id"),
            false,
        );
        let leaked = from_secrets(
            &secrets,
            &payload_for(Agent::Cursor, EventType::PostToolUse, Some(Tool::Mcp), "id"),
            false,
        );
        assert!(withheld.contains("withheld from the agent"), "{withheld}");
        assert!(!withheld.contains("compromised"), "{withheld}");
        assert!(leaked.contains("Consider it compromised."), "{leaked}");
        // Codex shows the message raw, Cursor renders it.
        assert!(withheld.starts_with("🛡️ "), "{withheld}");
        assert!(leaked.starts_with("**🚨 "), "{leaked}");
    }

    /// GIVEN a secret caught on a tool event or in a prompt
    /// WHEN the block message is built, with or without a session cleanup
    /// THEN only a tool event whose cleanup started says so, and a leaked
    /// secret is still to be considered compromised.
    #[test]
    fn session_file_cleanup_is_announced_when_it_started() {
        let secrets = [secret("AWS Keys", "valid", &["AKIAsomething"])];
        let cleaned = "ggshield also removes it from the agent's session file on disk.";
        let cases = [
            (EventType::PreToolUse, Some(Tool::Bash), true, true),
            (EventType::PostToolUse, Some(Tool::Mcp), true, true),
            (EventType::UserPrompt, None, true, false),
            (EventType::PreToolUse, Some(Tool::Bash), false, false),
        ];
        for (event_type, tool, started, expected) in cases {
            let msg = from_secrets(&secrets, &payload(event_type, tool, "id"), started);
            assert_eq!(
                msg.contains(cleaned),
                expected,
                "{event_type:?}/{started}: {msg}"
            );
        }
        let leaked = from_secrets(
            &secrets,
            &payload(EventType::PostToolUse, Some(Tool::Mcp), "id"),
            true,
        );
        assert!(leaked.contains("Consider it compromised."), "{leaked}");
        let vibe = from_secrets(
            &secrets,
            &payload_for(Agent::Vibe, EventType::PostToolUse, Some(Tool::Bash), "id"),
            true,
        );
        assert!(
            vibe.contains(
                "ggshield also removes it from the agent's session log on disk once the turn ends."
            ),
            "{vibe}"
        );
        let blocked = from_secrets(
            &secrets,
            &payload_for(Agent::Vibe, EventType::PreToolUse, Some(Tool::Bash), "id"),
            true,
        );
        assert!(
            blocked.contains(
                "ggshield also removes it from the agent's session files on disk once the session is closed, if that is within 30 minutes."
            ),
            "{blocked}"
        );
    }

    /// GIVEN every (event, tool) pair the dispatch table has an arm for
    /// WHEN the block message is built
    /// THEN each one lands on its own template, identified by its first line,
    /// which names GitGuardian.
    #[test]
    fn every_event_and_tool_pair_picks_its_template() {
        use EventType::{Other as OtherEvent, PostToolUse, PreToolUse, UserPrompt};
        use Tool::{Bash, Mcp, Other as OtherTool, Read};
        let cases = [
            (UserPrompt, None, "blocked this prompt"),
            (UserPrompt, Some(Bash), "blocked this prompt"),
            (UserPrompt, Some(Mcp), "blocked this prompt"),
            // The prompt's own Read payload is about a file, not the prompt.
            (
                UserPrompt,
                Some(Read),
                "blocked this prompt: the-identifier contains",
            ),
            // Claude withholds a Bash or Read output and leaks the others.
            (PostToolUse, Some(Bash), "withheld the command output"),
            (
                PostToolUse,
                Some(Read),
                "withheld the content of the-identifier",
            ),
            (
                PostToolUse,
                Some(Mcp),
                "detected 1 secret in the tool output",
            ),
            (
                PostToolUse,
                Some(OtherTool),
                "detected 1 secret in the tool output",
            ),
            (PostToolUse, None, "detected 1 secret in the tool output"),
            (PreToolUse, Some(Bash), "blocked this command"),
            (PreToolUse, Some(Read), "blocked access to the-identifier"),
            (PreToolUse, Some(Mcp), "blocked this tool call"),
            (PreToolUse, None, "blocked this tool call"),
            (OtherEvent, Some(Bash), "blocked this command"),
            (OtherEvent, Some(Read), "blocked access to the-identifier"),
            (OtherEvent, None, "blocked this tool call"),
        ];
        for (event_type, tool, expected) in cases {
            let p = payload(event_type, tool, "the-identifier");
            let msg = from_secrets(
                &[secret("AWS Keys", "valid", &["AKIAsomething"])],
                &p,
                false,
            );
            let first_line = msg.lines().next().expect("a first line");
            assert!(
                ["🛡️ GitGuardian ", "🚨 GitGuardian "]
                    .iter()
                    .any(|start| first_line.starts_with(start))
                    && first_line.contains(expected),
                "{event_type:?}/{tool:?}: {first_line}"
            );
        }
    }

    /// A secret whose matches carry the positions the API gives for `document`.
    fn located(document: &str, values: &[&str]) -> Secret {
        let mut secret = secret("Generic Password", "no_checker", values);
        for m in &mut secret.matches {
            let byte = document
                .find(&m.value)
                .expect("the value is in the document");
            let start = document[..byte].chars().count();
            m.index_start = Some(start);
            m.index_end = Some(start + m.value.chars().count() - 1);
        }
        secret
    }

    fn locations(secret: &Secret, document: &str, line_offset: u64) -> Vec<String> {
        let rendered = secret_lines(
            std::slice::from_ref(secret),
            document,
            line_offset,
            true,
            false,
        );
        rendered
            .split(HARD_BREAK)
            .skip(1)
            .map(str::to_string)
            .collect()
    }

    const TOKEN: &str = "local_4f0c8a2e-1b7d-4c3e-9a6f-2d5b8e1a2f38";

    /// GIVEN a multi-line prompt with a match and a second secret's value on its line
    /// WHEN the secret lines are built
    /// THEN the match's line and the text around it follow, every value censored.
    #[test]
    fn a_match_is_located_by_line_with_its_surroundings_censored() {
        let document = format!(
            "hello\nplease resume the session, résumé token: {TOKEN} and key AKIAsomething ok\nbye"
        );
        let secret = located(&document, &[TOKEN]);
        let other = located(&document, &["AKIAsomething"]);
        let lines = secret_lines(&[secret, other], &document, 0, true, false);
        let lines: Vec<&str> = lines.split(HARD_BREAK).collect();
        assert_eq!(
            lines[1],
            "    line 2: …sion, résumé token: local_4•••••••-••••-••••-••••-•••••e1a2f38 and key AKI•••••••i…"
        );
        assert_eq!(
            lines[3],
            "    line 2: …••••e1a2f38 and key AKI•••••••ing ok"
        );
    }

    /// GIVEN a ranged read, whose document starts one line before the range
    /// WHEN the block message locates a match
    /// THEN it gives the line in the file and none of the file's text.
    #[test]
    fn a_ranged_read_shows_the_line_in_the_file_only() {
        let document = format!("a\ntoken: {TOKEN}");
        let mut p = payload(EventType::PreToolUse, Some(Tool::Read), "/repo/.env");
        p.content = document.clone();
        p.read_range = Some((11, Some(20)));
        let msg = from_secrets(&[located(&document, &[TOKEN])], &p, false);
        assert!(msg.contains("e1a2f38\n    line 11\n"), "{msg}");
        assert!(!msg.contains("token: local"), "{msg}");
    }

    /// GIVEN a prompt holding a match
    /// WHEN the block message is built
    /// THEN it quotes the prompt around the match.
    #[test]
    fn a_prompt_is_quoted_around_the_match() {
        let document = format!("hi\ntoken: {TOKEN}");
        let mut p = payload(EventType::UserPrompt, None, "prompt");
        p.content = document.clone();
        let msg = from_secrets(&[located(&document, &[TOKEN])], &p, false);
        assert!(msg.contains("    line 2: token: local_4•••"), "{msg}");
    }

    /// GIVEN the one-line JSON dump of a tool output
    /// WHEN a match is located
    /// THEN the snippet comes from the string value the user saw, with no line.
    #[test]
    fn a_json_dump_shows_the_snippet_without_a_line() {
        let document = format!(r#"{{"stdout":"total 0\nresume token: {TOKEN}\ndone\n"}}"#);
        assert_eq!(
            locations(&located(&document, &[TOKEN]), &document, 0),
            ["    resume token: local_4•••••••-••••-••••-••••-•••••e1a2f38"]
        );
    }

    /// GIVEN Claude Code's command output, which reaches the hook as a JSON dump
    /// WHEN the block message locates a match
    /// THEN it gives the line in the decoded stdout and none of its text.
    #[test]
    fn a_json_command_output_shows_the_line_in_its_value_only() {
        let document = format!(r#"{{"stdout":"total 0\nresume token: {TOKEN}\ndone\n"}}"#);
        let mut p = payload(EventType::PostToolUse, Some(Tool::Bash), "ls");
        p.content = document.clone();
        let msg = from_secrets(&[located(&document, &[TOKEN])], &p, false);
        assert!(msg.contains("e1a2f38\n    line 2\n"), "{msg}");
        assert!(!msg.contains("resume token"), "{msg}");
    }

    /// GIVEN a Claude Code Edit output, whose `newString` holds only the edited text
    /// WHEN the block message locates a match in it
    /// THEN it gives no line, since a line of `newString` is not a line of the file.
    #[test]
    fn an_edit_output_gives_no_line() {
        let document = format!(
            r#"{{"filePath":"/repo/db.py","oldString":"def f():\n    key = None","newString":"def f():\n    key = '{TOKEN}'","originalFile":"import os\n\ndef f():\n    key = None\n"}}"#
        );
        let mut p = payload(EventType::PostToolUse, Some(Tool::Other), "Edit");
        p.content = document.clone();
        let msg = from_secrets(&[located(&document, &[TOKEN])], &p, false);
        assert!(!msg.contains("    line "), "{msg}");
    }

    /// GIVEN a prompt blocked on Junie, which repeats the message to the model
    /// WHEN the block message locates a match
    /// THEN it gives the line and none of the text around it.
    #[test]
    fn a_prompt_the_model_may_read_shows_the_line_only() {
        let document = format!("hi\ntoken: {TOKEN}");
        let mut p = payload_for(Agent::Junie, EventType::UserPrompt, None, "prompt");
        p.content = document.clone();
        let msg = from_secrets(&[located(&document, &[TOKEN])], &p, false);
        assert!(msg.contains("    line 2"), "{msg}");
        assert!(!msg.contains("token: local"), "{msg}");
    }

    /// GIVEN a generic high entropy secret with a position
    /// WHEN the secret lines are built
    /// THEN the reason line comes first, then the location.
    #[test]
    fn the_location_follows_the_generic_reason_line() {
        let document = format!("hi\ntoken: {TOKEN}");
        let mut secret = located(&document, &[TOKEN]);
        secret.detector_display_name = GENERIC_HIGH_ENTROPY_DETECTOR.into();
        let lines = secret_lines(&[secret], &document, 0, true, false);
        let lines: Vec<&str> = lines.split(HARD_BREAK).skip(1).collect();
        assert_eq!(
            lines,
            [
                GENERIC_REASON_LINE_TEMPLATE,
                "    line 2: token: local_4•••••••-••••-••••-••••-•••••e1a2f38",
            ]
        );
    }

    /// GIVEN a match with no position, or one that does not point at it
    /// WHEN the secret lines are built
    /// THEN there is no location line, as before positions existed.
    #[test]
    fn a_match_without_a_usable_position_is_not_located() {
        let document = format!("token: {TOKEN}");
        let mut secret = located(&document, &[TOKEN]);
        assert_eq!(locations(&secret, "", 0), Vec::<String>::new());
        secret.matches[0].index_start = Some(1);
        assert_eq!(locations(&secret, &document, 0), Vec::<String>::new());
        secret.matches[0].index_start = None;
        assert_eq!(locations(&secret, &document, 0), Vec::<String>::new());
    }
}
