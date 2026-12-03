use std::collections::BTreeMap;
use std::mem::take;
use std::time::Duration;

use gg_fs::locations::{Dir, Locations};

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    IgnoreKind, OutputHandler, ScanCache, ScanEvent, ScanInput, Scanned, Scanner, SecretScanConfig,
};

const CACHE_TTL: Duration = Duration::from_secs(15 * 60);

/// Runs scans.
pub struct Pipeline {
    /// The cache of results without secrets and of instance limits, if one is used.
    cache: Option<ScanCache>,
}

impl Pipeline {
    /// Returns a pipeline without a scan cache.
    pub fn stateless() -> Self {
        Self { cache: None }
    }

    /// Returns a pipeline with a scan cache in the cache directory of ggshield, or
    /// without one if that directory cannot be found.
    pub fn new() -> Self {
        let cache = Locations::current()
            .dir(Dir::Cache)
            .ok()
            .map(|directory| ScanCache::new(&directory, CACHE_TTL));
        Self { cache }
    }

    /// Returns the scan cache, if one is used.
    pub fn cache(&self) -> Option<&ScanCache> {
        self.cache.as_ref()
    }

    /// Scans `input` with `scanner`, passes each event to `output_handler` and lets
    /// it finish when the scan ends.
    ///
    /// Fails if the input fails, or with all scan failures if some content could not
    /// be scanned and no secret was found. The handler does not finish in that case.
    pub fn run<I: ScanInput>(
        &self,
        scanner: &Scanner,
        secret_config: &SecretScanConfig,
        input: I,
        mut output_handler: impl OutputHandler,
    ) -> Result<Summary, Error> {
        let mut summary = Summary::default();

        for event in scanner.scan(input, self.cache.as_ref()) {
            let mut event = event?;
            if let ScanEvent::Scanned(scanned) = &mut event {
                self.process_scanned_event(scanned, secret_config, &mut summary);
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

    /// Caches `scanned`, moves its ignored secrets to `ignored_secrets` unless
    /// `secret_config` keeps all secrets, and counts its secrets in `summary`.
    fn process_scanned_event(
        &self,
        scanned: &mut Scanned,
        secret_config: &SecretScanConfig,
        summary: &mut Summary,
    ) {
        let Scanned {
            secrets,
            ignored_secrets,
            cache_key,
            ..
        } = scanned;

        if let Some((cache, key)) = self.cache.as_ref().zip(cache_key.as_ref()) {
            cache.store(key, secrets);
        }

        if !secret_config.all_secrets {
            let (ignored, kept) = take(secrets)
                .into_iter()
                .partition(|secret| secret.ignore_reason.is_some());
            *secrets = kept;
            *ignored_secrets = ignored;
        }

        summary.scanned_count += 1;
        summary.total_secrets_count += secrets.len();
        for secret in ignored_secrets.iter() {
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
    use yare::parameterized;

    use super::*;
    use crate::scan_pipeline::{ExtendedMatch, IgnoreReason, Origin, Secret};
    use crate::test_support::secret_config;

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

    fn detectors(secrets: &[Secret]) -> Vec<&str> {
        secrets
            .iter()
            .map(|secret| secret.detector_display_name.as_str())
            .collect()
    }

    /// GIVEN a scanned document with a secret, a secret of an ignored detector and a
    /// known secret
    /// WHEN the pipeline processes it, with or without `--all-secrets`
    /// THEN ignored secrets move aside and are counted by kind unless all secrets
    /// are kept, and the remaining secrets are counted.
    #[parameterized(
        ignored_secrets_aside = {
            &[],
            &["AWS Keys"],
            &["Slack", "GitHub"],
            &[(IgnoreKind::IgnoredDetector, 1), (IgnoreKind::KnownSecret, 1)]
        },
        all_secrets_kept = {
            &["--all-secrets"],
            &["AWS Keys", "Slack", "GitHub"],
            &[],
            &[]
        },
    )]
    fn ignored_secrets_move_aside_unless_all_are_kept(
        arguments: &[&str],
        kept: &[&str],
        ignored: &[&str],
        ignored_counts: &[(IgnoreKind, usize)],
    ) {
        let config = secret_config("version: 2\n", arguments);
        let mut scanned = Scanned {
            origin: Origin::Document {
                docset: "docset.jsonl".into(),
                id: "doc-1".into(),
            },
            secrets: vec![
                secret("AWS Keys", "a1", None),
                secret("Slack", "b2", Some(IgnoreKind::IgnoredDetector)),
                secret("GitHub", "c3", Some(IgnoreKind::KnownSecret)),
            ],
            ignored_secrets: Vec::new(),
            cache_key: None,
        };
        let mut summary = Summary::default();

        Pipeline::stateless().process_scanned_event(&mut scanned, &config, &mut summary);

        assert_eq!(detectors(&scanned.secrets), kept);
        assert_eq!(detectors(&scanned.ignored_secrets), ignored);
        assert_eq!(summary.total_secrets_count, kept.len());
        assert_eq!(
            summary.ignored_count_by_kind,
            ignored_counts.iter().copied().collect()
        );
    }
}
