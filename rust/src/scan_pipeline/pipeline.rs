use std::collections::BTreeMap;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    IgnoreKind, OutputHandler, ScanCache, ScanEvent, ScanInput, Scanned, Scanner,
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
            if let ScanEvent::Error { error, .. } = event {
                summary.errors.push(error);
            }
        }

        if summary.total_secrets_count == 0 && !summary.errors.is_empty() {
            return Err(Cause::ScanFailures(summary.errors).into());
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
    pub errors: Vec<Error>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::scan_pipeline::{CacheKey, ExtendedMatch, IgnoreReason, Origin, Secret};

    fn secret(detector: &str, value: &str, ignored: Option<IgnoreKind>) -> Secret {
        Secret {
            policy: "Secrets detection".to_string(),
            detector_display_name: detector.to_string(),
            matches: vec![ExtendedMatch::new("token".into(), value.into(), &[], None)],
            known_secret: false,
            ignore_reason: ignored.map(|kind| IgnoreReason { kind, detail: None }),
            validity: None,
            incident_url: None,
            documentation_url: None,
            vault: None,
        }
    }

    fn scanned(secrets: Vec<Secret>, ignored_secrets: Vec<Secret>) -> Scanned {
        Scanned {
            origin: Origin::Document {
                docset: "docset.jsonl".into(),
                id: "doc-1".into(),
            },
            secrets,
            ignored_secrets,
            cache_key: None,
        }
    }

    /// GIVEN a scanned document with a secret and two ignored secrets
    /// WHEN the pipeline processes it
    /// THEN the secret is counted, and the ignored secrets are counted by kind.
    #[test]
    fn ignored_secrets_are_counted_by_kind() {
        let scanned = scanned(
            vec![secret("AWS Keys", "a1", None)],
            vec![
                secret("Slack", "b2", Some(IgnoreKind::IgnoredDetector)),
                secret("GitHub", "c3", Some(IgnoreKind::KnownSecret)),
            ],
        );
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
        let cache = ScanCache::new(directory.path(), Duration::from_secs(900));
        let key = CacheKey::new(&["doc-1"]);
        let ignored_secrets = match ignored {
            true => vec![secret("Slack", "b2", Some(IgnoreKind::IgnoredDetector))],
            false => Vec::new(),
        };
        let scanned = Scanned {
            cache_key: Some(key.clone()),
            ..scanned(Vec::new(), ignored_secrets)
        };

        Pipeline::new(Some(&cache)).process_scanned_event(&scanned, &mut Summary::default());

        assert_eq!(cache.lookup(&key).is_some(), cached);
    }
}
