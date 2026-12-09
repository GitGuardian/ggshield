use std::collections::BTreeMap;

use indexmap::IndexMap;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    IgnoreKind, OutputHandler, ReportScan, ScanCache, ScanEvent, ScanInput, Scanned, Scanner,
};

/// Runs scans.
pub struct Pipeline<'cache> {
    /// The cache of results without secrets, if one is used.
    result_cache: Option<&'cache ScanCache>,
}

impl<'cache> Pipeline<'cache> {
    /// Returns a pipeline that reuses the fresh results of `result_cache` and stores
    /// new results in it. Without a cache, all content is scanned and no result is
    /// stored.
    pub fn new(result_cache: Option<&'cache ScanCache>) -> Self {
        Self { result_cache }
    }

    /// Scans `input` with `scanner`, passes each event to `output_handler` and lets
    /// it finish when the scan ends.
    ///
    /// Fails if the input fails, or with all scan failures if some content could not
    /// be scanned and no secret was found. The handler does not finish in that case.
    pub fn run<I: ScanInput>(
        &self,
        scanner: &Scanner,
        input: I,
        mut output_handler: impl OutputHandler,
    ) -> Result<Summary, Error> {
        let mut summary = Summary::default();

        for event in scanner.scan(input, self.result_cache) {
            let event = event?;
            if let ScanEvent::Scanned(scanned) = &event {
                self.process_scanned_event(scanned, &mut summary);
            }
            output_handler.on_event(&event)?;
            if let ScanEvent::Error { files, error } = event {
                let mut scans: Vec<ReportScan> = Vec::new();
                for origin in files {
                    if !scans.contains(&origin.scan) {
                        scans.push(origin.scan);
                    }
                }
                summary.errors.push(ScanFailure { scans, error });
            }
        }

        if summary.total_secrets_count == 0 && !summary.errors.is_empty() {
            let errors = summary.errors.into_iter().map(|failure| failure.error);
            return Err(Cause::ScanFailures(errors.collect()).into());
        }
        output_handler.process_scan(&summary)?;
        Ok(summary)
    }

    /// Stores `scanned` in the result cache if one is used and it has no ignored
    /// secret, and counts its secrets in `summary`.
    fn process_scanned_event(&self, scanned: &Scanned, summary: &mut Summary) {
        let Scanned {
            secrets,
            ignored_secrets,
            cache_key,
            ..
        } = scanned;

        if ignored_secrets.is_empty()
            && let Some((cache, key)) = self.result_cache.zip(cache_key.as_ref())
        {
            cache.store(key, secrets);
        }

        summary.scanned_count += 1;
        summary.total_secrets_count += secrets.len();
        for secret in ignored_secrets {
            if let Some(reason) = &secret.ignore_reason {
                let count = summary
                    .ignored_count_by_kind
                    .entry(reason.kind)
                    .or_default();
                *count += 1;
            }
        }
    }
}

/// The outcome of a scan, from which a command derives its exit code.
#[derive(Default)]
pub struct Summary {
    /// The number of scannables scanned.
    pub scanned_count: usize,
    /// The number of secrets in the results.
    pub total_secrets_count: usize,
    /// The number of ignored secrets left out of the results, by kind of reason.
    pub ignored_count_by_kind: BTreeMap<IgnoreKind, usize>,
    /// The errors of the scannables that could not be scanned.
    pub errors: Vec<ScanFailure>,
}

/// A group of scannables that could not be scanned.
pub struct ScanFailure {
    /// The scans of the report that the scannables belong to.
    pub scans: Vec<ReportScan>,
    /// Why the group could not be scanned.
    pub error: Error,
}

impl Summary {
    /// Returns the failure to report for each scan of the report that has one, in
    /// the order of their first failure. It is the first failure that is not a
    /// server outage, else the last.
    pub fn reported_failures(&self) -> IndexMap<&ReportScan, String> {
        let mut errors_by_scan: IndexMap<&ReportScan, Vec<&Error>> = IndexMap::new();
        for failure in &self.errors {
            for scan in &failure.scans {
                errors_by_scan.entry(scan).or_default().push(&failure.error);
            }
        }
        errors_by_scan
            .into_iter()
            .filter_map(|(scan, errors)| {
                let error = errors
                    .iter()
                    .find(|error| !matches!(error.cause(), Cause::ServerUnavailable(_)))
                    .or(errors.last())?;
                Some((scan, format!("Some files were not scanned: {error}")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::scan_pipeline::CacheKey;
    use crate::subcommands::secret::scan::ai_hook::ApiError;
    use crate::utils::test_utils::{ignored_secret, scanned, secret, status_error};

    fn server_outage() -> Error {
        Cause::ServerUnavailable(ApiError::Status {
            status: 503,
            detail: None,
        })
        .into()
    }

    fn rejected_request() -> Error {
        Cause::ApiClient(status_error(400, "rejected")).into()
    }

    /// GIVEN content of one scan that could not be scanned for one or two reasons
    /// WHEN the failures to report are chosen
    /// THEN the scan has one: the first that is not a server outage, else the last.
    #[parameterized(
        outage_then_rejection = { vec![server_outage(), rejected_request()], 1 },
        rejection_then_outage = { vec![rejected_request(), server_outage()], 0 },
        outages_only = { vec![server_outage(), server_outage()], 1 },
    )]
    fn one_failure_is_reported(errors: Vec<Error>, reported: usize) {
        let description = format!("Some files were not scanned: {}", errors[reported]);
        let summary = Summary {
            errors: errors
                .into_iter()
                .map(|error| ScanFailure {
                    scans: vec![ReportScan::Command],
                    error,
                })
                .collect(),
            ..Summary::default()
        };

        let failures = summary.reported_failures();

        assert_eq!(
            failures,
            IndexMap::from([(&ReportScan::Command, description)])
        );
    }

    /// GIVEN a failure of content of two scans, then a failure of the second scan
    /// WHEN the failures to report are chosen
    /// THEN each scan has its own, and both scans have the failure they share.
    #[test]
    fn each_scan_reports_its_failure() {
        let first = ReportScan::SubScan("a.jsonl".to_string());
        let second = ReportScan::SubScan("b.jsonl".to_string());
        let summary = Summary {
            errors: vec![
                ScanFailure {
                    scans: vec![first.clone(), second.clone()],
                    error: server_outage(),
                },
                ScanFailure {
                    scans: vec![second.clone()],
                    error: rejected_request(),
                },
            ],
            ..Summary::default()
        };
        let description = |error: Error| format!("Some files were not scanned: {error}");

        let failures = summary.reported_failures();

        assert_eq!(
            failures,
            IndexMap::from([
                (&first, description(server_outage())),
                (&second, description(rejected_request())),
            ])
        );
    }

    /// GIVEN a scanned document with a secret and two ignored secrets
    /// WHEN the pipeline processes it
    /// THEN the secret is counted, and the ignored secrets are counted by kind.
    #[test]
    fn ignored_secrets_are_counted_by_kind() {
        let scanned = Scanned {
            ignored_secrets: vec![
                ignored_secret("Slack", "b2", IgnoreKind::IgnoredDetector),
                ignored_secret("GitHub", "c3", IgnoreKind::KnownSecret),
            ],
            ..scanned("doc-1", vec![secret("AWS Keys", "a1")])
        };
        let mut summary = Summary::default();

        Pipeline::new(None).process_scanned_event(&scanned, &mut summary);

        assert_eq!(summary.total_secrets_count, 1);
        assert_eq!(
            summary.ignored_count_by_kind,
            BTreeMap::from([
                (IgnoreKind::IgnoredDetector, 1),
                (IgnoreKind::KnownSecret, 1)
            ])
        );
    }

    /// GIVEN a scanned document without secrets, with or without an ignored secret
    /// WHEN the pipeline processes it with a result cache
    /// THEN the result is stored only if no secret was ignored.
    #[parameterized(
        no_secret = { false, true },
        ignored_secret_only = { true, false },
    )]
    fn a_result_with_an_ignored_secret_is_not_cached(ignored: bool, cached: bool) {
        let directory = tempdir().expect("tempdir");
        let cache = ScanCache::new(directory.path());
        let key = CacheKey::new(&["doc-1"]);
        let ignored_secrets = match ignored {
            true => vec![ignored_secret("Slack", "b2", IgnoreKind::IgnoredDetector)],
            false => Vec::new(),
        };
        let scanned = Scanned {
            ignored_secrets,
            cache_key: Some(key.clone()),
            ..scanned("doc-1", Vec::new())
        };

        Pipeline::new(Some(&cache)).process_scanned_event(&scanned, &mut Summary::default());

        assert_eq!(cache.lookup(&key).is_some(), cached);
    }
}
