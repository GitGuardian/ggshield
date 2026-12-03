use std::collections::{BTreeMap, BTreeSet};

use annotate_snippets::renderer::DecorStyle;
use annotate_snippets::{Annotation, AnnotationKind, Group, Level, Renderer, Snippet};
use anstyle::{AnsiColor, Style};
use gitguardian_api::models::validity::Validity;
use log::LevelFilter;

use crate::error::Error;
use crate::output::{Output, pluralize, styled, terminal_width};
use crate::scan_pipeline::output_handler::group_by_ignore_sha;
use crate::scan_pipeline::{
    ExtendedMatch, IgnoreKind, MatchSpan, OutputHandler, ScanEvent, Scanned, Secret,
    SecretScanConfig, Summary, censor_string,
};

const HIGHLIGHT: Style = AnsiColor::BrightYellow.on_default().bold();

/// The width of a verbose report, which no line reaches. It is far below
/// `usize::MAX` because the renderer multiplies the width.
const UNLIMITED_WIDTH: usize = usize::MAX / 4;

/// Writes a report for people, with the lines around each secret.
pub struct TextOutputHandler {
    output: Output,
    show_secrets: bool,
    ignore_known_secrets: bool,
    renderer: Renderer,
    /// Whether the report starts with the version of the secrets engine.
    verbose: bool,
    /// The version of the secrets engine, if the scanner reported it.
    secrets_engine_version: Option<String>,
    /// The report of the results handled so far.
    report: String,
}

impl TextOutputHandler {
    /// Returns the handler of the output destination and display options of
    /// `secret_config`. Verbose output keeps long lines whole and shows the version
    /// of the secrets engine.
    pub fn new(secret_config: &SecretScanConfig) -> Self {
        let verbose = *secret_config.global.verbosity.value() >= LevelFilter::Debug;
        let width = if verbose {
            UNLIMITED_WIDTH
        } else {
            terminal_width()
        };
        Self {
            output: Output::new(secret_config.output.clone()),
            show_secrets: secret_config.show_secrets,
            ignore_known_secrets: secret_config.ignore_known_secrets,
            renderer: Renderer::styled()
                .decor_style(DecorStyle::Unicode)
                .term_width(width),
            verbose,
            secrets_engine_version: None,
            report: String::new(),
        }
    }

    /// Adds the secrets of `scanned` to the report.
    fn on_scanned(&mut self, scanned: &Scanned) {
        let groups = group_by_ignore_sha(&scanned.secrets);
        let hidden_count = scanned.ignored_secrets.len();
        if groups.is_empty() && hidden_count == 0 {
            return;
        }
        let filename = scanned.origin.filename();
        self.report.push_str(&format!(
            "\n{}: {} {} detected",
            styled(&filename, HIGHLIGHT),
            groups.len(),
            pluralize(groups.len(), "secret", "secrets"),
        ));
        if hidden_count > 0 {
            self.report.push_str(&format!(
                ", {hidden_count} ignored - use the `--all-secrets` option to display {}",
                pluralize(hidden_count, "it", "them"),
            ));
        }
        self.report.push_str("\n\n");

        let lines = self.document_lines(scanned);
        let report: Vec<Group> = groups
            .iter()
            .map(|(ignore_sha, secrets)| secret_group(&filename, &lines, ignore_sha, secrets))
            .collect();
        self.report.push_str(&self.renderer.render(&report));
        self.report.push('\n');
    }

    /// Returns the lines around the secrets of `scanned`, by index, with every
    /// match, ignored ones included, censored unless secrets are shown.
    fn document_lines(&self, scanned: &Scanned) -> BTreeMap<usize, String> {
        let mut lines = BTreeMap::new();
        for found in scanned.secrets.iter().flat_map(|secret| &secret.matches) {
            let Some(span) = found.span else {
                continue;
            };
            let first = span.line_start - found.lines_before_secret.len();
            let context = found
                .lines_before_secret
                .iter()
                .chain(&found.lines_with_secret)
                .chain(&found.lines_after_secret);
            for (index, line) in (first..).zip(context) {
                lines.entry(index).or_insert_with(|| line.clone());
            }
        }
        if !self.show_secrets {
            let secrets = scanned.secrets.iter().chain(&scanned.ignored_secrets);
            for found in secrets.flat_map(|secret| &secret.matches) {
                censor(&mut lines, found);
            }
        }
        lines
    }
}

impl OutputHandler for TextOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        match event {
            ScanEvent::Started(info) => {
                self.secrets_engine_version = info.secrets_engine_version.clone();
            }
            ScanEvent::Scanned(scanned) => self.on_scanned(scanned),
            ScanEvent::Skipped(_) | ScanEvent::Error { .. } => {}
        }
        Ok(())
    }

    fn process_scan(self, summary: &Summary) -> Result<(), Error> {
        let mut report = String::new();
        if self.verbose {
            report.push_str(&format!(
                "\nsecrets-engine-version: {}\n",
                self.secrets_engine_version.as_deref().unwrap_or("unknown")
            ));
        }
        report.push_str(&self.report);
        if self.report.is_empty() {
            let message = if self.ignore_known_secrets {
                "No new secrets have been found"
            } else {
                "No secrets have been found"
            };
            report.push_str(&format!("\n{message}\n"));
        }
        let known_count = summary
            .ignored_count_by_kind
            .get(&IgnoreKind::KnownSecret)
            .copied()
            .unwrap_or_default();
        if self.ignore_known_secrets && known_count > 0 {
            report.push_str(&format!(
                "\nWarning: {known_count} {} ignored because {} already known by your \
                 GitGuardian dashboard and you used the `--ignore-known-secrets` option.\n",
                pluralize(known_count, "secret", "secrets"),
                pluralize(known_count, "it is", "they are"),
            ));
        }
        self.output.text(&report)
    }
}

/// Replaces the value of `found` in `lines` with its censored value.
fn censor(lines: &mut BTreeMap<usize, String>, found: &ExtendedMatch) {
    let Some(span) = found.span else {
        return;
    };
    let censored = censor_string(&found.value);
    for (index, part) in (span.line_start..=span.line_end).zip(censored.split('\n')) {
        let Some(line) = lines.get_mut(&index) else {
            continue;
        };
        let start = if index == span.line_start {
            span.column_start
        } else {
            0
        };
        let end = if index == span.line_end {
            span.column_end
        } else {
            line.chars().count()
        };
        let before: String = line.chars().take(start).collect();
        let after: String = line.chars().skip(end).collect();
        *line = format!("{before}{part}{after}");
    }
}

/// Returns the report of the secret that `secrets` share: the lines of `filename`
/// around its matches, taken from `lines`, and what is known about it.
fn secret_group<'a>(
    filename: &str,
    lines: &BTreeMap<usize, String>,
    ignore_sha: &str,
    secrets: &[&'a Secret],
) -> Group<'a> {
    let secret = secrets[0];
    let mut notes = Vec::new();
    if let Some(validity) = &secret.validity {
        notes.push(format!("Validity: {}", validity_text(validity)));
    }
    notes.push(format!("Occurrences: {}", secrets.len()));
    match secret.incident_url.as_deref() {
        Some(url) if secret.known_secret && !url.is_empty() => {
            notes.push(format!("Known by GitGuardian dashboard: {url}"));
        }
        _ if secret.known_secret => notes.push("Known by GitGuardian dashboard".to_string()),
        _ => notes.push("Not known by GitGuardian dashboard".to_string()),
    }
    notes.push(format!("Secret SHA: {ignore_sha}"));
    if let Some(vault) = &secret.vault {
        let location: Vec<&str> = [&vault.vault_type, &vault.name, &vault.path]
            .into_iter()
            .filter_map(Option::as_deref)
            .collect();
        let mut note = String::from("Found in vault");
        if !location.is_empty() {
            note.push_str(&format!(": {}", location.join(", ")));
        }
        if let Some(count) = vault.path_count {
            let count = count as usize;
            let locations = pluralize(count, "location", "locations");
            note.push_str(&format!(" ({count} {locations})"));
        }
        notes.push(note);
    }
    if let Some(reason) = &secret.ignore_reason {
        notes.push(format!("Ignored: {reason}"));
    }

    let mut group = Level::ERROR
        .with_name("secret")
        .primary_title(secret.detector_display_name.as_str())
        .elements(snippets(filename, lines, secrets))
        .elements(
            notes
                .into_iter()
                .map(|note| Level::NOTE.no_name().message(note)),
        );
    if let Some(url) = &secret.documentation_url {
        group = group.element(
            Level::HELP
                .no_name()
                .message(format!("Detector documentation: {url}")),
        );
    }
    group
}

/// Returns one snippet per block of consecutive lines around the matches of
/// `secrets`, with each match underlined and labeled with its type.
fn snippets<'a>(
    filename: &str,
    lines: &BTreeMap<usize, String>,
    secrets: &[&'a Secret],
) -> Vec<Snippet<'a, Annotation<'a>>> {
    let matches: Vec<(&'a str, MatchSpan, usize, usize)> = secrets
        .iter()
        .flat_map(|secret| &secret.matches)
        .filter_map(|found| {
            let span = found.span?;
            let first = span.line_start - found.lines_before_secret.len();
            let last = span.line_end + found.lines_after_secret.len();
            Some((found.match_type.as_str(), span, first, last))
        })
        .collect();
    let indices: BTreeSet<usize> = matches
        .iter()
        .flat_map(|(_, _, first, last)| *first..=*last)
        .collect();

    let mut blocks: Vec<(usize, usize)> = Vec::new();
    for index in indices {
        match blocks.last_mut() {
            Some((_, last)) if *last + 1 == index => *last = index,
            _ => blocks.push((index, index)),
        }
    }

    blocks
        .into_iter()
        .map(|(first, last)| {
            let block: Vec<&str> = (first..=last)
                .map(|index| lines.get(&index).map_or("", String::as_str))
                .collect();
            let annotations: Vec<Annotation> = matches
                .iter()
                .filter(|(_, span, _, _)| (first..=last).contains(&span.line_start))
                .map(|(match_type, span, _, _)| {
                    let start = byte_offset(&block, span.line_start - first, span.column_start);
                    let end = byte_offset(&block, span.line_end - first, span.column_end);
                    AnnotationKind::Primary.span(start..end).label(*match_type)
                })
                .collect();
            Snippet::source(block.join("\n"))
                .path(filename.to_string())
                .line_start(first + 1)
                .fold(false)
                .annotations(annotations)
        })
        .collect()
}

/// Returns the byte offset of the character at `column` of line `line` in the
/// text made of `lines` joined by newlines.
fn byte_offset(lines: &[&str], line: usize, column: usize) -> usize {
    let line_start: usize = lines[..line].iter().map(|line| line.len() + 1).sum();
    let content = lines[line];
    let column = content
        .char_indices()
        .nth(column)
        .map_or(content.len(), |(offset, _)| offset);
    line_start + column
}

/// Returns the name of `validity` as the dashboard shows it.
fn validity_text(validity: &Validity) -> &str {
    match validity {
        Validity::Valid => "Valid",
        Validity::Invalid => "Invalid",
        Validity::Unknown => "Unknown",
        Validity::FailedToCheck => "Failed to Check",
        Validity::NoChecker => "No Checker",
        Validity::Other(id) => match id.as_str() {
            "cannot_check" => "Cannot Check",
            "not_checked" => "Not Checked",
            id => id,
        },
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;
    use crate::scan_pipeline::IgnoreReason;
    use crate::utils::test_utils::{scanned, secret, secret_config};

    const LINES: [&str; 5] = [
        "pässword = hunter2hunter2hunter2",
        "ignored = zzzzignoredvaluezzzz",
        "key = BEGINsecretline",
        "middlesecretline",
        "ENDsecretline tail",
    ];

    fn secret_in_lines(value: &str, ignore_reason: Option<IgnoreReason>) -> Secret {
        let content = LINES.join("\n");
        let offset = content.find(value).expect("value");
        let start = content[..offset].chars().count();
        let end = start + value.chars().count() - 1;
        Secret {
            matches: vec![ExtendedMatch::new(
                "password".to_string(),
                value.to_string(),
                &LINES,
                Some((start, end)),
            )],
            ignore_reason,
            ..secret("Generic Password", value)
        }
    }

    /// GIVEN a secret on one line, a secret on three lines and an ignored secret on
    /// a line around both
    /// WHEN the report is written, with or without `--show-secrets`
    /// THEN the values of all three appear only with `--show-secrets`.
    #[parameterized(
        hidden = { false },
        shown = { true },
    )]
    fn secrets_appear_only_when_shown(show_secrets: bool) {
        let ignored = IgnoreReason {
            kind: IgnoreKind::IgnoredMatch,
            detail: None,
        };
        let scanned = Scanned {
            ignored_secrets: vec![secret_in_lines("zzzzignoredvaluezzzz", Some(ignored))],
            ..scanned(
                "doc-1",
                vec![
                    secret_in_lines("hunter2hunter2hunter2", None),
                    secret_in_lines("BEGINsecretline\nmiddlesecretline\nENDsecretline", None),
                ],
            )
        };
        let mut handler = TextOutputHandler {
            output: Output::default(),
            show_secrets,
            ignore_known_secrets: false,
            renderer: Renderer::plain(),
            verbose: false,
            secrets_engine_version: None,
            report: String::new(),
        };

        handler.on_scanned(&scanned);

        for value in [
            "hunter2hunter2hunter2",
            "zzzzignoredvaluezzzz",
            "BEGINsecretline",
            "middlesecretline",
            "ENDsecretline",
        ] {
            assert_eq!(handler.report.contains(value), show_secrets, "{value}");
        }
    }

    /// GIVEN a secret on a line longer than a terminal is wide
    /// WHEN the report is written with `-v`
    /// THEN the line is kept whole.
    #[test]
    fn a_verbose_report_keeps_a_long_line_whole() {
        let tail = "x".repeat(500);
        let line = format!("password = hunter2hunter2hunter2 {tail}");
        let start = "password = ".len();
        let end = start + "hunter2hunter2hunter2".len() - 1;
        let found = ExtendedMatch::new(
            "password".to_string(),
            "hunter2hunter2hunter2".to_string(),
            &[line.as_str()],
            Some((start, end)),
        );
        let scanned = scanned(
            "doc-1",
            vec![Secret {
                matches: vec![found],
                ..secret("Generic Password", "hunter2hunter2hunter2")
            }],
        );
        let mut handler = TextOutputHandler::new(&secret_config("version: 2\n", &["-v"]));

        handler.on_scanned(&scanned);

        assert!(handler.report.contains(&tail));
    }
}
