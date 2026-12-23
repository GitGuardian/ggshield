use std::collections::{BTreeMap, BTreeSet};
use std::iter::{self, repeat};
use std::ops::RangeInclusive;

use annotate_snippets::renderer::DecorStyle;
use annotate_snippets::{Annotation, AnnotationKind, Group, Level, Renderer, Snippet};
use anstyle::{AnsiColor, Style};
use gitguardian_api::models::validity::Validity;
use tracing::level_filters::LevelFilter;

use crate::error::Error;
use crate::output::{Output, pluralize, styled, terminal_width};
use crate::scan_pipeline::output_handler::group_by_ignore_sha;
use crate::scan_pipeline::{
    ExtendedMatch, IgnoreKind, MatchSpan, OutputHandler, PatchLineNumbers, ScanEvent, Scanned,
    Secret, SecretScanConfig, Summary, Vault, censor_string,
};

const HIGHLIGHT: Style = AnsiColor::BrightYellow.on_default().bold();
const MARKER: Style = AnsiColor::Cyan.on_default();
const SECRET_VALUE: Style = AnsiColor::BrightRed.on_default();
const LINE_NUMBER: Style = AnsiColor::White.on_default().dimmed();
const COMMIT_INFO: Style = AnsiColor::BrightYellow.on_default();

/// The indent of the details of a secret.
const INDENT: &str = "   ";

/// The width of a verbose report and of a patch, which no line reaches. It is far below
/// `usize::MAX` because the renderer multiplies the width.
const UNLIMITED_WIDTH: usize = usize::MAX / 4;

/// Writes a report for human readers with the details
/// of each secret and the lines around it.
pub struct TextOutputHandler {
    output: Output,
    show_secrets: bool,
    ignore_known_secrets: bool,
    renderer: Renderer,
    /// The width that the lines of a document are cut to. A patch is never cut,
    /// so that the numbers at the start of its lines stay.
    width: usize,
    /// Whether the report starts with the version of the secrets engine.
    verbose: bool,
    /// The version of the secrets engine, if the scanner reported it.
    secrets_engine_version: Option<String>,
    /// The report of the results handled so far.
    report: String,
    /// The header of the commit whose sub-scan started, until the report shows a
    /// result of the commit.
    commit_header: Option<String>,
}

impl TextOutputHandler {
    /// Returns the handler of the output destination and display options of
    /// `secret_config`. Verbose output keeps long lines whole and shows the version
    /// of the secrets engine.
    pub fn new(secret_config: &SecretScanConfig) -> Self {
        let verbose = *secret_config.global.logging.verbosity.value() >= LevelFilter::DEBUG;
        let width = if verbose {
            UNLIMITED_WIDTH
        } else {
            terminal_width()
        };
        let renderer = Renderer::styled()
            .decor_style(DecorStyle::Ascii)
            .error(HIGHLIGHT)
            .context(SECRET_VALUE)
            .line_num(LINE_NUMBER);
        Self {
            output: Output::new(secret_config.output.clone()),
            show_secrets: secret_config.show_secrets,
            ignore_known_secrets: secret_config.ignore_known_secrets,
            renderer,
            width,
            verbose,
            secrets_engine_version: None,
            report: String::new(),
            commit_header: None,
        }
    }

    /// Adds the secrets of `scanned` to the report, after the header of its commit
    /// if they are the first results of the commit.
    fn on_scanned(&mut self, scanned: &Scanned) {
        let groups = group_by_ignore_sha(&scanned.secrets);
        let hidden_count = scanned.ignored_secrets.len();
        if groups.is_empty() && hidden_count == 0 {
            return;
        }
        if let Some(header) = self.commit_header.take() {
            self.report.push_str(&header);
        }
        let filename = &scanned.origin.name;
        let marker = styled(">", MARKER);
        self.report.push_str(&format!(
            "\n{marker} {}: {} {} detected\n",
            styled(filename, HIGHLIGHT),
            groups.len(),
            pluralize(groups.len(), "secret", "secrets"),
        ));
        if hidden_count > 0 {
            self.report.push_str(&format!(
                "{marker} {}  {hidden_count} {} ignored - use the `--all-secrets` option to \
                 display {}\n",
                " ".repeat(filename.chars().count()),
                pluralize(hidden_count, "secret", "secrets"),
                pluralize(hidden_count, "it", "them"),
            ));
        }

        let lines = self.document_lines(scanned);
        let numbers = patch_line_numbers(scanned);
        let width = if numbers.is_empty() {
            self.width
        } else {
            UNLIMITED_WIDTH
        };
        let renderer = self.renderer.clone().term_width(width);
        for (ignore_sha, secrets) in &groups {
            self.report.push_str(&secret_header(ignore_sha, secrets));
            if let Some(snippet) = snippet(&lines, &numbers, secrets) {
                let group = Group::with_level(Level::ERROR).element(snippet);
                self.report.push_str(&renderer.render(&[group]));
                self.report.push('\n');
            }
        }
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
            ScanEvent::SubScan(sub_scan) => {
                self.commit_header = sub_scan.author.as_ref().map(|author| {
                    format!(
                        "\n{}\nAuthor: {} <{}>\nDate: {}\n",
                        styled(&format!("commit {}", sub_scan.id), COMMIT_INFO),
                        author.name,
                        author.email,
                        author.date,
                    )
                });
            }
            ScanEvent::Scanned(scanned) => self.on_scanned(scanned),
            ScanEvent::Skipped(_) | ScanEvent::Error { .. } | ScanEvent::Layer(_) => {}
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

/// Returns the numbers of the lines around the secrets of `scanned`, by index, if
/// the document is a patch. Empty otherwise.
fn patch_line_numbers(scanned: &Scanned) -> BTreeMap<usize, PatchLineNumbers> {
    let mut numbers = BTreeMap::new();
    let matches = scanned.secrets.iter().flat_map(|secret| &secret.matches);
    for found in matches {
        let Some(span) = found.span else {
            continue;
        };
        let first = span.line_start - found.lines_before_secret.len();
        let indexed_numbers = (first..).zip(&found.patch_line_numbers);
        for (index, line_numbers) in indexed_numbers {
            numbers.insert(index, *line_numbers);
        }
    }
    numbers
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

/// Returns the details of the secret that `secrets` share, in the order and words
/// of the Python report.
fn secret_header(ignore_sha: &str, secrets: &[&Secret]) -> String {
    let secret = secrets[0];
    let mut header = format!(
        "\n{} Secret detected: {}\n",
        styled(">>", MARKER),
        styled(&secret.detector_display_name, HIGHLIGHT),
    );
    if let Some(validity) = &secret.validity {
        header.push_str(&format!(
            "{INDENT}Validity: {}\n",
            styled(validity_text(validity), HIGHLIGHT)
        ));
    }
    header.push_str(&format!(
        "{INDENT}Occurrences: {}\n",
        styled(&secrets.len().to_string(), HIGHLIGHT)
    ));
    let known = if secret.known_secret { "YES" } else { "NO" };
    header.push_str(&format!(
        "{INDENT}Known by GitGuardian dashboard: {known}\n"
    ));
    let incident_url = match secret.incident_url.as_deref() {
        Some(url) if secret.known_secret && !url.is_empty() => url,
        _ => "N/A",
    };
    header.push_str(&format!("{INDENT}Incident URL: {incident_url}\n"));
    header.push_str(&format!(
        "{INDENT}Secret SHA: {}\n",
        styled(ignore_sha, HIGHLIGHT)
    ));
    match &secret.vault {
        None => header.push_str(&format!("{INDENT}Secret found in vault: No\n")),
        Some(Vault {
            path_count: None, ..
        }) => header.push_str(&format!("{INDENT}Secret found in vault: Yes\n")),
        Some(Vault {
            vault_type,
            name,
            path,
            path_count: Some(count),
        }) => {
            let count = *count as usize;
            let locations = pluralize(count, "location", "locations");
            let value = |value: &Option<String>| value.clone().unwrap_or_else(|| "N/A".to_string());
            header.push_str(&format!(
                "{INDENT}Secret found in vault: Yes ({count} {locations})\n\
                 {INDENT}├─ Vault Type: {}\n\
                 {INDENT}├─ Vault Name: {}\n\
                 {INDENT}└─ Secret Path: {}\n",
                value(vault_type),
                value(name),
                value(path),
            ));
        }
    }
    if let Some(url) = &secret.documentation_url {
        header.push_str(&format!("{INDENT}Detector documentation: {url}\n"));
    }
    if let Some(reason) = &secret.ignore_reason {
        header.push_str(&format!("{INDENT}Ignored: {reason}\n"));
    }
    header.push('\n');
    header
}

/// Returns the lines around the matches of `secrets`, taken from `lines`, with
/// each match underlined and labeled with its type. A match on one line also gets
/// the color of a secret value. Lines between two blocks of consecutive lines fold
/// into `...`. Returns `None` if no match has a position.
///
/// The lines of a patch, which have `numbers`, start with their numbers in the
/// file before and after the change, in place of their index in the document.
fn snippet<'a>(
    lines: &BTreeMap<usize, String>,
    numbers: &BTreeMap<usize, PatchLineNumbers>,
    secrets: &[&'a Secret],
) -> Option<Snippet<'a, Annotation<'a>>> {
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
    let first = *indices.first()?;
    let last = *indices.last()?;
    let prefixes = patch_line_prefixes(numbers, first..=last);
    let prefix_length = prefixes.first().map_or(0, |prefix| prefix.chars().count());
    let source: Vec<String> = (first..=last)
        .zip(prefixes.iter().map(String::as_str).chain(repeat("")))
        .map(|(index, prefix)| format!("{prefix}{}", lines.get(&index).map_or("", String::as_str)))
        .collect();
    let source: Vec<&str> = source.iter().map(String::as_str).collect();

    let mut blocks: Vec<(usize, usize)> = Vec::new();
    for index in indices {
        match blocks.last_mut() {
            Some((_, end)) if *end + 1 == index => *end = index,
            _ => blocks.push((index, index)),
        }
    }
    let shown = blocks.into_iter().map(|(start, end)| {
        let start = byte_offset(&source, start - first, 0);
        let end = byte_offset(&source, end - first, usize::MAX);
        AnnotationKind::Visible.span(start..end)
    });
    let underlined = matches.iter().flat_map(|(match_type, span, _, _)| {
        let start = byte_offset(
            &source,
            span.line_start - first,
            prefix_length + span.column_start,
        );
        let end = byte_offset(
            &source,
            span.line_end - first,
            prefix_length + span.column_end,
        );
        let underline = AnnotationKind::Primary.span(start..end).label(*match_type);
        let value = (span.line_start == span.line_end).then(|| {
            AnnotationKind::Context
                .span(start..end)
                .highlight_source(true)
        });
        iter::once(underline).chain(value)
    });
    let source: String = source.iter().map(|line| format!("{line}\n")).collect();
    Some(
        Snippet::source(source)
            .line_start(first + 1)
            .line_numbering(prefixes.is_empty())
            .annotations(shown)
            .annotations(underlined),
    )
}

/// Returns the numbers of the lines of `indices`, one prefix per line, padded to
/// the width of the largest number. Empty if `numbers` is empty.
fn patch_line_prefixes(
    numbers: &BTreeMap<usize, PatchLineNumbers>,
    indices: RangeInclusive<usize>,
) -> Vec<String> {
    if numbers.is_empty() {
        return Vec::new();
    }
    let shown: Vec<PatchLineNumbers> = indices
        .map(|index| numbers.get(&index).copied().unwrap_or_default())
        .collect();
    let width = shown
        .iter()
        .flat_map(|line| [line.pre_index, line.post_index])
        .flatten()
        .max()
        .map_or(1, |number| number.to_string().len());
    let number =
        |number: Option<usize>| number.map_or_else(String::new, |number| number.to_string());
    shown
        .iter()
        .map(|line| {
            format!(
                "{:>width$} {:>width$} | ",
                number(line.pre_index),
                number(line.post_index)
            )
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
pub(super) fn validity_text(validity: &Validity) -> &str {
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
    use anstream::adapter::strip_str;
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
            width: UNLIMITED_WIDTH,
            verbose: false,
            secrets_engine_version: None,
            report: String::new(),
            commit_header: None,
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

    /// GIVEN one secret found twice, ten lines apart, before an empty last line,
    /// and an ignored secret
    /// WHEN the report is written
    /// THEN the details come first, the lines between both places fold, and the
    /// empty last line is shown.
    #[test]
    fn a_report_lists_the_details_then_the_lines() {
        let lines: Vec<String> = (1..=14)
            .map(|number| match number {
                2 | 12 => "token = hunter2hunter2hunter2".to_string(),
                14 => String::new(),
                number => format!("line {number}"),
            })
            .collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let found_at = |line: usize| {
            let start: usize = lines[..line]
                .iter()
                .map(|line| line.len() + 1)
                .sum::<usize>()
                + 8;
            let found = ExtendedMatch::new(
                "password".to_string(),
                "hunter2hunter2hunter2".to_string(),
                &lines,
                Some((start, start + 20)),
            );
            Secret {
                matches: vec![found],
                ..secret("Generic Password", "hunter2hunter2hunter2")
            }
        };
        let scanned = Scanned {
            ignored_secrets: vec![secret("Generic Password", "ignored")],
            ..scanned("doc-1", vec![found_at(1), found_at(11)])
        };
        let mut handler = TextOutputHandler {
            output: Output::default(),
            show_secrets: true,
            ignore_known_secrets: false,
            renderer: Renderer::plain().decor_style(DecorStyle::Ascii),
            width: UNLIMITED_WIDTH,
            verbose: false,
            secrets_engine_version: None,
            report: String::new(),
            commit_header: None,
        };

        handler.on_scanned(&scanned);

        let expected = format!(
            "
> doc-1: 1 secret detected
>        1 secret ignored - use the `--all-secrets` option to display it

>> Secret detected: Generic Password
   Occurrences: 2
   Known by GitGuardian dashboard: NO
   Incident URL: N/A
   Secret SHA: {}
   Secret found in vault: No

   |
 1 | line 1
 2 | token = hunter2hunter2hunter2
   |         ^^^^^^^^^^^^^^^^^^^^^ password
 3 | line 3
 4 | line 4
...
10 | line 10
11 | line 11
12 | token = hunter2hunter2hunter2
   |         ^^^^^^^^^^^^^^^^^^^^^ password
13 | line 13
14 |
   |
",
            found_at(1).ignore_sha()
        );
        assert_eq!(strip_str(&handler.report).to_string(), expected);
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
