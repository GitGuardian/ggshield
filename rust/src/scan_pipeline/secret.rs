use std::fmt;
use std::sync::LazyLock;

use gitguardian_api::models::secret_incident::SecretIncident;
use gitguardian_api::models::validity::Validity;
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::scan_pipeline::SecretScanConfig;

/// The number of lines shown around a secret, counting the line that holds it.
const NB_CONTEXT_LINES: usize = 3;

/// The largest number of characters that censoring reveals at each end of a value.
const MAXIMUM_CENSOR_LENGTH: usize = 60;

/// The header of a hunk of a patch, with the first line numbers of the hunk.
static HUNK_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@@ -(?P<pre_index>\d+),?\d* \+(?P<post_index>\d+),?\d* @@(?P<trailing> .+)?")
        .expect("valid hunk header pattern")
});

/// A secret found in a document.
pub struct Secret {
    /// The name of the detector that found the secret.
    pub detector_display_name: String,
    /// The policy that the secret breaks.
    pub policy: String,
    /// Where the secret appears in the document.
    pub matches: Vec<ExtendedMatch>,
    /// Whether the secret is already known on the dashboard.
    pub known_secret: bool,
    /// Why the secret does not fail the scan, if it does not.
    pub ignore_reason: Option<IgnoreReason>,
    /// Whether the secret works, if the API checked it.
    pub validity: Option<Validity>,
    /// The URL of the incident on the dashboard, if the secret is known.
    pub incident_url: Option<String>,
    /// The details of the incident on the dashboard, if the scan fetches them.
    pub incident_details: Option<Box<SecretIncident>>,
    /// The URL of the documentation of the detector.
    pub documentation_url: Option<String>,
    /// Where a vault stores the secret, if a vault known to GitGuardian does.
    pub vault: Option<Vault>,
}

/// Where a vault stores a secret.
pub struct Vault {
    pub vault_type: Option<String>,
    pub name: Option<String>,
    pub path: Option<String>,
    /// The number of paths of the vault that hold the secret.
    pub path_count: Option<u32>,
}

/// One part of a secret, with the lines of the document around it.
pub struct ExtendedMatch {
    /// The kind of value, as the detector names it.
    pub match_type: String,
    /// The matched text.
    pub value: String,
    /// The position of the match in the document, if it is known.
    pub span: Option<MatchSpan>,
    /// The lines before the first line of the match.
    pub lines_before_secret: Vec<String>,
    /// The lines that hold the match.
    pub lines_with_secret: Vec<String>,
    /// The lines after the last line of the match.
    pub lines_after_secret: Vec<String>,
    /// The numbers of the lines before, with and after the match, if the
    /// document is a patch. Empty otherwise.
    pub patch_line_numbers: Vec<PatchLineNumbers>,
}

/// The numbers of a line of a patch in the file before the change, `pre_index`,
/// and after it, `post_index`. An added line has no `pre_index`, a removed line no
/// `post_index`, and a hunk header neither, unless git wrote text after it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PatchLineNumbers {
    pub pre_index: Option<usize>,
    pub post_index: Option<usize>,
}

/// The position of a match, as 0-based line indices and character columns.
///
/// Columns count characters, not bytes. `column_end` is the column after the last
/// character of the match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchSpan {
    pub line_start: usize,
    pub line_end: usize,
    pub column_start: usize,
    pub column_end: usize,
}

/// Why a secret does not fail the scan.
pub struct IgnoreReason {
    pub kind: IgnoreKind,
    pub detail: Option<String>,
}

/// The kinds of reasons for which a secret does not fail the scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreKind {
    NotIntroduced,
    BackendExcluded,
    IgnoredMatch,
    IgnoredDetector,
    KnownSecret,
}

impl fmt::Display for IgnoreReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            IgnoreKind::IgnoredMatch => "Match ignored via local .gitguardian yaml",
            IgnoreKind::IgnoredDetector => "Detector ignored via local .gitguardian yaml",
            IgnoreKind::KnownSecret => {
                "Secret is known in dashboard and --ignore-known-secrets is used"
            }
            IgnoreKind::NotIntroduced => "Secret was not in added in commit",
            IgnoreKind::BackendExcluded => "Excluded by dashboard",
        };
        match self.detail.as_deref() {
            Some(detail) if !detail.is_empty() => write!(f, "{kind} ({detail})"),
            _ => f.write_str(kind),
        }
    }
}

/// Returns `text` with its middle hidden behind `*`, keeping the first and last
/// sixth, `+`, `-` and whitespace.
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
    chars
        .iter()
        .enumerate()
        .map(|(index, &character)| {
            let hidden = (censor_start..censor_end).contains(&index)
                && !(character == '+' || character == '-' || character.is_whitespace());
            if hidden { '*' } else { character }
        })
        .collect()
}

impl Secret {
    /// Returns the hash that identifies the secret in the ignored matches of the
    /// configuration.
    pub fn ignore_sha(&self) -> String {
        let mut matches: Vec<&ExtendedMatch> = self.matches.iter().collect();
        matches.sort_by(|a, b| a.match_type.cmp(&b.match_type));
        let hashable: String = matches
            .iter()
            .map(|found| format!("{},{}", found.value, found.match_type))
            .collect();
        format!("{:x}", Sha256::digest(hashable))
    }

    /// Returns why the ignore rules of `secret_config` apply to the secret, if they do.
    pub fn compute_ignore_reason(&self, secret_config: &SecretScanConfig) -> Option<IgnoreReason> {
        let ignore_sha = self.ignore_sha();
        let is_ignored_match = secret_config.ignored_matches.iter().any(|ignored| {
            let ignored = ignored.value.as_str();
            ignored == ignore_sha || self.matches.iter().any(|found| found.value == ignored)
        });
        let kind = if is_ignored_match {
            IgnoreKind::IgnoredMatch
        } else if secret_config
            .ignored_detectors
            .contains(&self.detector_display_name)
        {
            IgnoreKind::IgnoredDetector
        } else if secret_config.ignore_known_secrets && self.known_secret {
            IgnoreKind::KnownSecret
        } else {
            return None;
        };
        Some(IgnoreReason { kind, detail: None })
    }
}

impl ExtendedMatch {
    /// Returns the match of `value` at the character `indices` of the document made
    /// of `lines`, with the lines around it.
    pub fn new(
        match_type: String,
        value: String,
        lines: &[&str],
        indices: Option<(usize, usize)>,
    ) -> Self {
        let span = indices.and_then(|(start, end)| MatchSpan::new(lines, start, end));
        let owned = |lines: &[&str]| lines.iter().map(ToString::to_string).collect();
        let (before, with, after) = match span {
            Some(span) => (
                owned(
                    &lines[span.line_start.saturating_sub(NB_CONTEXT_LINES - 1)..span.line_start],
                ),
                owned(&lines[span.line_start..=span.line_end]),
                owned(&lines[span.line_end + 1..lines.len().min(span.line_end + NB_CONTEXT_LINES)]),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            match_type,
            value,
            span,
            lines_before_secret: before,
            lines_with_secret: with,
            lines_after_secret: after,
            patch_line_numbers: Vec::new(),
        }
    }

    /// Returns the match with the numbers of its lines, taken from `numbers`,
    /// the numbers of each line of the patch it was found in.
    pub fn with_patch_line_numbers(mut self, numbers: &[PatchLineNumbers]) -> Self {
        if let Some(span) = self.span {
            let first = span.line_start - self.lines_before_secret.len();
            let last = span.line_end + self.lines_after_secret.len();
            self.patch_line_numbers = numbers
                .get(first..=last)
                .map(<[PatchLineNumbers]>::to_vec)
                .unwrap_or_default();
        }
        self
    }

    /// Returns the numbers of the first line of the match in the patch, if the
    /// document is a patch.
    pub fn first_line_numbers(&self) -> Option<PatchLineNumbers> {
        self.patch_line_numbers
            .get(self.lines_before_secret.len())
            .copied()
    }

    /// Returns the numbers of the last line of the match in the patch, if the
    /// document is a patch.
    pub fn last_line_numbers(&self) -> Option<PatchLineNumbers> {
        let last = self.lines_before_secret.len() + self.lines_with_secret.len().max(1) - 1;
        self.patch_line_numbers.get(last).copied()
    }
}

/// Returns the numbers of each of `lines`, the lines of a patch whose hunks
/// start with their `@@` header.
///
/// The text that git writes after a hunk header gets the `pre_index` of the
/// hunk as both numbers. A line that is not part of a hunk has no number.
pub fn patch_line_numbers(lines: &[&str]) -> Vec<PatchLineNumbers> {
    let (mut pre_index, mut post_index) = (0, 0);
    let mut numbers = Vec::with_capacity(lines.len());
    for line in lines {
        let line_numbers = match line.chars().next() {
            Some(' ') => {
                pre_index += 1;
                post_index += 1;
                PatchLineNumbers {
                    pre_index: Some(pre_index),
                    post_index: Some(post_index),
                }
            }
            Some('+') => {
                post_index += 1;
                PatchLineNumbers {
                    pre_index: None,
                    post_index: Some(post_index),
                }
            }
            Some('-') => {
                pre_index += 1;
                PatchLineNumbers {
                    pre_index: Some(pre_index),
                    post_index: None,
                }
            }
            Some('@') => match HUNK_HEADER.captures(line) {
                Some(captures) => {
                    let start = |name: &str| captures[name].parse::<usize>().unwrap_or_default();
                    pre_index = start("pre_index").saturating_sub(1);
                    post_index = start("post_index").saturating_sub(1);
                    match captures.name("trailing") {
                        Some(_) => PatchLineNumbers {
                            pre_index: Some(pre_index),
                            post_index: Some(pre_index),
                        },
                        None => PatchLineNumbers::default(),
                    }
                }
                None => PatchLineNumbers::default(),
            },
            _ => PatchLineNumbers::default(),
        };
        numbers.push(line_numbers);
    }
    numbers
}

impl MatchSpan {
    /// Returns the position of the characters from `index_start` to `index_end`,
    /// both included, in the document made of `lines`. The indices count characters,
    /// not bytes.
    pub fn new(lines: &[&str], index_start: usize, index_end: usize) -> Option<Self> {
        let mut offset = 0;
        let mut start = None;
        for (number, line) in lines.iter().enumerate() {
            let length = line.chars().count() + 1;
            if start.is_none() && index_start < offset + length {
                start = Some((number, index_start - offset));
            }
            if let Some((line_start, column_start)) = start
                && index_end <= offset + length
            {
                return Some(Self {
                    line_start,
                    line_end: number,
                    column_start,
                    column_end: index_end.checked_sub(offset)? + 1,
                });
            }
            offset += length;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;
    use crate::utils::test_utils::{secret, secret_config};

    const LINES: [&str; 7] = ["1", "2", "3", "4", "5", "6", "7"];

    /// GIVEN a document and the character indices of a match
    /// WHEN the position of the match is computed
    /// THEN it has the lines and character columns of the match, with the end column
    /// after its last character.
    #[parameterized(
        first_line = { &["key = abc"], 6, 8, (0, 0, 6, 9) },
        second_line = { &["a", "token"], 2, 6, (1, 1, 0, 5) },
        across_lines = { &["ab", "cd", "ef"], 1, 4, (0, 1, 1, 2) },
        multibyte_characters = { &["é = abc"], 4, 6, (0, 0, 4, 7) },
    )]
    fn a_match_span_has_the_lines_and_columns_of_the_match(
        lines: &[&str],
        index_start: usize,
        index_end: usize,
        expected: (usize, usize, usize, usize),
    ) {
        let (line_start, line_end, column_start, column_end) = expected;

        assert_eq!(
            MatchSpan::new(lines, index_start, index_end),
            Some(MatchSpan {
                line_start,
                line_end,
                column_start,
                column_end,
            })
        );
    }

    /// GIVEN character indices beyond the end of a document
    /// WHEN the position of the match is computed
    /// THEN there is none.
    #[parameterized(
        start_out_of_bounds = { 99, 100 },
        end_out_of_bounds = { 0, 99 },
    )]
    fn a_match_span_beyond_the_document_is_none(index_start: usize, index_end: usize) {
        assert_eq!(MatchSpan::new(&["hello"], index_start, index_end), None);
    }

    /// GIVEN a match on a line at the start, the middle or the end of a document
    /// WHEN the extended match is built
    /// THEN it holds at most two lines before and two lines after the match.
    #[parameterized(
        first_line = { 0, &[], &["2", "3"] },
        middle_line = { 3, &["2", "3"], &["5", "6"] },
        last_line = { 6, &["5", "6"], &[] },
    )]
    fn an_extended_match_holds_the_lines_around_the_match(
        line: usize,
        before: &[&str],
        after: &[&str],
    ) {
        let index = line * 2;

        let extended_match = ExtendedMatch::new(
            "token".to_string(),
            LINES[line].to_string(),
            &LINES,
            Some((index, index)),
        );

        assert_eq!(extended_match.lines_before_secret, before);
        assert_eq!(extended_match.lines_with_secret, [LINES[line]]);
        assert_eq!(extended_match.lines_after_secret, after);
    }

    /// GIVEN a secret with two matches, not sorted by match type
    /// WHEN its ignore hash is computed
    /// THEN it is the hash ggshield computes for the same matches.
    #[test]
    fn the_ignore_sha_is_the_one_of_ggshield() {
        let secret = Secret {
            matches: vec![
                ExtendedMatch::new("client_secret".into(), "s3cr3t".into(), &[], None),
                ExtendedMatch::new("client_id".into(), "my-id".into(), &[], None),
            ],
            ..secret("Generic Client Secret", "s3cr3t")
        };

        assert_eq!(
            secret.ignore_sha(),
            "56d9543295c23ef8566bff7be8268e74df8f08c50e9263d228991427c0ce0e15"
        );
    }

    /// GIVEN a secret and ignore rules of the config file and the command line
    /// WHEN its ignore reason is computed
    /// THEN an ignored match, by hash or by value, comes before an ignored detector,
    /// which comes before a known secret, and a known secret is only ignored with
    /// `--ignore-known-secrets`.
    #[parameterized(
        not_ignored = { "", &[], false, None },
        ignored_hash = {
            "  ignored_matches:\n  - match: {sha}\n", &[], false, Some(IgnoreKind::IgnoredMatch)
        },
        ignored_value = {
            "  ignored_matches:\n  - match: s3cr3tv4lu3\n", &[], false, Some(IgnoreKind::IgnoredMatch)
        },
        ignored_detector = {
            "  ignored_detectors: [AWS Keys]\n", &[], false, Some(IgnoreKind::IgnoredDetector)
        },
        match_before_detector = {
            "  ignored_detectors: [AWS Keys]\n  ignored_matches:\n  - match: s3cr3tv4lu3\n",
            &[], false, Some(IgnoreKind::IgnoredMatch)
        },
        detector_before_known_secret = {
            "  ignored_detectors: [AWS Keys]\n", &["--ignore-known-secrets"], true,
            Some(IgnoreKind::IgnoredDetector)
        },
        known_secret = { "", &["--ignore-known-secrets"], true, Some(IgnoreKind::KnownSecret) },
        known_secret_kept = { "", &[], true, None },
    )]
    fn ignore_rules_apply_in_order(
        secret_settings: &str,
        arguments: &[&str],
        known_secret: bool,
        expected: Option<IgnoreKind>,
    ) {
        let secret = Secret {
            known_secret,
            ..secret("AWS Keys", "s3cr3tv4lu3")
        };
        let secret_settings = secret_settings.replace("{sha}", &secret.ignore_sha());
        let config = secret_config(
            &format!("version: 2\nsecret:\n{secret_settings}"),
            arguments,
        );

        let reason = secret.compute_ignore_reason(&config);

        assert_eq!(reason.map(|reason| reason.kind), expected);
    }

    /// GIVEN a match value
    /// WHEN it is censored
    /// THEN a sixth is revealed at each end and `+`, `-` and whitespace survive.
    #[parameterized(
        empty = { "", "" },
        two_characters = { "ab", "**" },
        three_characters = { "abc", "**c" },
        a_sixth_at_each_end = { "abcdefghijkl", "ab********kl" },
        signs_and_whitespace = { "aa++--  zz", "aa++--  zz" },
    )]
    fn censoring_reveals_a_sixth_at_each_end(value: &str, expected: &str) {
        assert_eq!(censor_string(value), expected);
    }

    /// GIVEN a match without indices
    /// WHEN the extended match is built
    /// THEN it has no position and no lines.
    #[test]
    fn an_extended_match_without_indices_has_no_lines() {
        let extended_match =
            ExtendedMatch::new("token".to_string(), "abc".to_string(), &LINES, None);

        assert_eq!(extended_match.span, None);
        assert!(extended_match.lines_with_secret.is_empty());
    }
}
