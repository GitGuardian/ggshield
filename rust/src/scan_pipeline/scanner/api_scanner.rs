use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::iter::{from_fn, once, repeat};
use std::mem::take;
use std::num::NonZeroUsize;
use std::thread::available_parallelism;

use gitguardian_api::api::v1::multiscan::MultiScan;
use gitguardian_api::api::v1::scan_create_incidents::ScanCreateIncidents;
use gitguardian_api::api::v1::secret_incident::RetrieveSecretIncident;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::{HeaderMap, StatusCode};
use gitguardian_api::models::diff_kind::DiffKind;
use gitguardian_api::models::scan_result::ScanResult;
use gitguardian_api::models::secret_incident::SecretIncident;
use gitguardian_client::Error as ClientError;
use gitguardian_client::ureq::Client;
use pariter::IteratorExt;
use serde_json::error::Category;
use tracing::debug;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    CacheKey, ContentKind, Document, ExtendedMatch, IgnoreKind, IgnoreReason, InputItem, Origin,
    ScanCache, ScanEvent, ScanInput, ScanLimits, Scanned, ScannerInfo, Secret, SecretScanConfig,
    SkipReason, Skipped, Vault, patch_line_numbers,
};
use crate::services::ApiClient;
use crate::telemetry::to_headers;

/// The size in bytes reserved in a request for the data around the documents.
const SIZE_METADATA_OVERHEAD: usize = 10_240;

/// The longest file name the API accepts, in characters.
const API_PATH_MAX_LENGTH: usize = 256;

/// The size in bytes of the separator between two documents in a request.
const LIST_SEPARATOR_SIZE: usize = 2;

/// Scans content for secrets with the GitGuardian API, with one instance and one
/// token.
#[derive(Debug)]
pub struct ApiScanner {
    /// The client for the instance and token of the command.
    client: Client,
    /// The limits each scan applies.
    limits: ScanLimits,
    /// The number of requests sent in parallel.
    workers: NonZeroUsize,
    /// The part of every cache key that identifies the instance and the token.
    scope: CacheKey,
    /// The secret scan settings of the command.
    secret_config: SecretScanConfig,
    /// What the report shows about the scanner.
    info: ScannerInfo,
}

impl ApiScanner {
    /// Returns a scanner that sends its requests with `api_client`. The limits of
    /// the instance apply unless `secret_config` overrides them.
    pub fn new(api_client: ApiClient, secret_config: &SecretScanConfig) -> Self {
        let ApiClient {
            client,
            api_url,
            token,
            check,
        } = api_client;
        let key = CacheKey::new(&[&api_url.to_string(), &token]);
        let mut limits = ScanLimits::from(&check);
        if let Some(size) = secret_config.maximum_document_size {
            limits.maximum_document_size = size.get();
        }
        if let Some(count) = secret_config.maximum_documents_per_scan {
            limits.maximum_documents_per_scan = count.get();
        }

        let processors = available_parallelism().unwrap_or(NonZeroUsize::MIN);
        let workers = processors.min(secret_config.maximum_workers);
        debug!(workers, ?limits, "the API scanner is ready");

        Self {
            client,
            limits,
            workers,
            scope: key,
            secret_config: secret_config.clone(),
            info: ScannerInfo {
                secrets_engine_version: check.secrets_engine_version,
            },
        }
    }

    /// Returns the limits of the instance, with the overrides of the secret config.
    pub fn limits(&self) -> ScanLimits {
        self.limits
    }

    /// Scans the content of `input`, reusing fresh results from `cache` when one is
    /// given. Requests are sent as the iterator advances.
    ///
    /// The first event is [`ScanEvent::Started`]. Then each scannable yields one
    /// event, except a group the instance does not scan, which yields one
    /// [`ScanEvent::Error`]. An error of the input is yielded as is.
    pub fn scan<'scan, I: ScanInput>(
        &'scan self,
        input: I,
        cache: Option<&'scan ScanCache>,
    ) -> impl Iterator<Item = Result<ScanEvent, Error>> + use<'scan, I> {
        let client = self.client.clone();
        let secret_config = self.secret_config.clone();
        let workers = self.workers.get();
        let headers = to_headers(&input.metadata());
        let items = input.scannables();
        let started = ScanEvent::Started(self.info.clone());
        let events = self
            .batch_scannables(items, cache)
            .parallel_map_custom(
                |options| options.threads(workers),
                move |batched| match batched {
                    Batched::Event(event) => vec![Ok(event)],
                    Batched::Failed(error) => vec![Err(error)],
                    Batched::Batch(documents) => {
                        Self::scan_batch(&client, &headers, &secret_config, documents)
                            .into_iter()
                            .map(Ok)
                            .collect()
                    }
                },
            )
            .flatten();
        once(Ok(started)).chain(self.with_incident_details(events))
    }

    /// Returns `events` with the details of its dashboard incident in each reported
    /// secret that has an incident. Each incident is fetched once. Without the
    /// `with_incident_details` setting, the events are returned unchanged.
    fn with_incident_details<'scan, E: Iterator<Item = Result<ScanEvent, Error>>>(
        &'scan self,
        events: E,
    ) -> impl Iterator<Item = Result<ScanEvent, Error>> + use<'scan, E> {
        let mut incidents: HashMap<u32, Option<Box<SecretIncident>>> = HashMap::new();
        events.map(move |event| {
            let mut event = event?;
            if let ScanEvent::Scanned(scanned) = &mut event
                && self.secret_config.with_incident_details
            {
                for secret in &mut scanned.secrets {
                    let Some(incident_id) = Self::incident_id(secret) else {
                        continue;
                    };
                    secret.incident_details = match incidents.entry(incident_id) {
                        Entry::Occupied(fetched) => fetched.get().clone(),
                        Entry::Vacant(missing) => missing
                            .insert(Self::incident_details(&self.client, incident_id)?)
                            .clone(),
                    };
                }
            }
            Ok(event)
        })
    }

    /// Fetches the details of the dashboard incident `incident_id`. Returns `None`
    /// if the API refuses the request for a reason other than the token, for
    /// example for an incident that the token cannot read.
    fn incident_details(
        client: &Client,
        incident_id: u32,
    ) -> Result<Option<Box<SecretIncident>>, Error> {
        let call = RetrieveSecretIncident {
            incident_id,
            with_occurrences: Some(0),
        };
        match client.send(&call) {
            Ok(details) => Ok(Some(Box::new(details))),
            Err(ClientError::Api(ApiError::Status { status, .. }))
                if status.is_client_error() && status != StatusCode::UNAUTHORIZED =>
            {
                debug!(incident_id, %status, "the API returned no incident details");
                Ok(None)
            }
            Err(error) => Err(Error::from(error).context(format!(
                "The details of incident {incident_id} could not be retrieved."
            ))),
        }
    }

    /// Returns the id of the dashboard incident of `secret`, from its incident URL.
    fn incident_id(secret: &Secret) -> Option<u32> {
        let url = secret.incident_url.as_deref()?;
        url.rsplit('/').next()?.parse().ok()
    }

    /// Turns `items` into events that need no request and batches of documents to
    /// send. An error of the input ends the batching, and the documents not yet
    /// sent are dropped.
    fn batch_scannables<'scan, S: Iterator<Item = Result<InputItem, Error>>>(
        &'scan self,
        items: S,
        cache: Option<&'scan ScanCache>,
    ) -> impl Iterator<Item = Batched> + use<'scan, S> {
        let cache = cache.filter(|_| self.secret_config.source_uuid.is_none());
        let maximum_documents = self.limits.maximum_documents_per_scan.max(1);
        let maximum_payload_size = self.maximum_payload_size();
        let mut items = items;
        let mut batch: Vec<ApiDocument> = Vec::new();
        let mut failed = false;
        from_fn(move || 'batching: {
            if failed {
                break 'batching None;
            }
            for item in items.by_ref() {
                let item = match item {
                    Ok(item) => item,
                    Err(error) => {
                        failed = true;
                        batch.clear();
                        break 'batching Some(Batched::Failed(error));
                    }
                };
                let document = match self.api_document_from_input(item, cache) {
                    Ok(document) => document,
                    Err(event) => break 'batching Some(Batched::Event(*event)),
                };
                let payload_size: usize = batch.iter().map(|document| document.size).sum();
                let fits = batch.len() < maximum_documents
                    && payload_size + document.size <= maximum_payload_size;
                if !fits {
                    let full = take(&mut batch);
                    batch.push(document);
                    break 'batching Some(Batched::Batch(full));
                }
                batch.push(document);
            }
            if batch.is_empty() {
                None
            } else {
                Some(Batched::Batch(take(&mut batch)))
            }
        })
    }

    /// Returns the document to send for `item`, or its event if no request is needed.
    fn api_document_from_input(
        &self,
        item: InputItem,
        cache: Option<&ScanCache>,
    ) -> Result<ApiDocument, Box<ScanEvent>> {
        let scannable = match item {
            InputItem::Scannable(scannable) => scannable,
            InputItem::Skipped(skipped) => return Err(Box::new(ScanEvent::Skipped(skipped))),
        };
        let Document {
            origin,
            content,
            kind,
        } = scannable
            .read(self.limits.maximum_document_size)
            .map_err(|skipped| Box::new(ScanEvent::Skipped(skipped)))?;
        let filename = self.filename(&origin);

        let key = cache.map(|_| CacheKey::new(&[self.scope.as_str(), &filename, &content]));
        if let (Some(cache), Some(key)) = (cache, &key)
            && let Some(secrets) = cache.lookup(key)
        {
            return Err(Box::new(ScanEvent::Scanned(Scanned {
                origin,
                secrets,
                ignored_secrets: Vec::new(),
                cache_key: None,
            })));
        }

        let payload =
            gitguardian_api::models::document::Document::new(content).with_filename(filename);
        let size = serde_json::to_vec(&payload)
            .map_or(usize::MAX, |encoded| encoded.len() + LIST_SEPARATOR_SIZE);
        let limit = self.maximum_payload_size();
        if size > limit {
            return Err(Box::new(ScanEvent::Skipped(Skipped {
                origin,
                reason: SkipReason::OverPayloadLimit { limit },
            })));
        }
        Ok(ApiDocument {
            origin,
            payload,
            key,
            size,
            kind,
        })
    }

    /// Returns the largest size in bytes of the documents of one request.
    fn maximum_payload_size(&self) -> usize {
        self.limits
            .maximum_payload_size
            .saturating_sub(SIZE_METADATA_OVERHEAD)
    }

    /// Returns the name under which the API receives the document of `origin`.
    fn filename(&self, origin: &Origin) -> String {
        let name = origin.name.as_str();
        let name = match self.secret_config.filename_only {
            true => name.rsplit(['/', '\\']).next().unwrap_or(name),
            false => name,
        };
        let skip = name.chars().count().saturating_sub(API_PATH_MAX_LENGTH);
        name.chars().skip(skip).collect()
    }

    /// Scans `documents` in one request with `headers` and returns their events.
    fn scan_batch(
        client: &Client,
        headers: &HeaderMap,
        secret_config: &SecretScanConfig,
        documents: Vec<ApiDocument>,
    ) -> Vec<ScanEvent> {
        let mut entries = Vec::with_capacity(documents.len());
        let mut payloads = Vec::with_capacity(documents.len());
        for document in documents {
            entries.push(SentDocument {
                origin: document.origin,
                kind: document.kind,
                key: document.key,
            });
            payloads.push(document.payload);
        }
        let (response, payloads) = match secret_config.source_uuid {
            Some(source_uuid) => {
                let call = ScanCreateIncidents::new(source_uuid, payloads);
                (client.send_with_headers(&call, headers), call.documents)
            }
            None => {
                let call = MultiScan {
                    all_secrets: Some(true),
                    ..MultiScan::new(payloads)
                };
                (client.send_with_headers(&call, headers), call.documents)
            }
        };
        Self::scan_events_from_response(response, entries, payloads, secret_config)
    }

    /// Returns the secrets that `result` reports for `content`, with their ignore
    /// reasons.
    fn secrets(
        content: &str,
        kind: ContentKind,
        result: ScanResult,
        secret_config: &SecretScanConfig,
    ) -> Vec<Secret> {
        let mut lines: Vec<&str> = content.split('\n').collect();
        if kind == ContentKind::Patch && lines.len() > 1 && lines.last() == Some(&"") {
            // A patch has no line after its last newline
            lines.pop();
        }
        let numbers = if kind == ContentKind::Patch {
            Some(patch_line_numbers(&lines))
        } else {
            None
        };
        result
            .policy_breaks
            .into_iter()
            .map(|policy_break| {
                let ignore_reason = match (&policy_break.diff_kind, policy_break.is_excluded) {
                    (Some(DiffKind::Deletion | DiffKind::Context), _) => Some(IgnoreReason {
                        kind: IgnoreKind::NotIntroduced,
                        detail: None,
                    }),
                    (_, true) => Some(IgnoreReason {
                        kind: IgnoreKind::BackendExcluded,
                        detail: policy_break.exclude_reason.clone(),
                    }),
                    _ => None,
                };
                let mut secret = Secret {
                    policy: policy_break.policy,
                    detector_display_name: policy_break.break_type,
                    matches: policy_break
                        .matches
                        .into_iter()
                        .map(|found| {
                            let indices = found
                                .index_start
                                .zip(found.index_end)
                                .map(|(start, end)| (start as usize, end as usize));
                            let found = ExtendedMatch::new(
                                found.match_type,
                                found.r#match,
                                &lines,
                                indices,
                            );
                            match &numbers {
                                Some(numbers) => found.with_patch_line_numbers(numbers),
                                None => found,
                            }
                        })
                        .collect(),
                    known_secret: policy_break.known_secret,
                    ignore_reason: None,
                    validity: policy_break.validity,
                    incident_url: policy_break.incident_url,
                    incident_details: None,
                    documentation_url: policy_break.documentation_url,
                    vault: if policy_break.is_vaulted {
                        Some(Vault {
                            vault_type: policy_break.vault_type,
                            name: policy_break.vault_name,
                            path: policy_break.vault_path,
                            path_count: policy_break.vault_path_count,
                        })
                    } else {
                        None
                    },
                };
                secret.ignore_reason =
                    ignore_reason.or_else(|| secret.compute_ignore_reason(secret_config));
                secret
            })
            .collect()
    }

    /// Returns the events of the documents of one request, from its response. The
    /// ignored secrets of a document are left out of its secrets, unless
    /// `secret_config` keeps all secrets.
    ///
    /// A request that GitGuardian rejects with status 400 skips all its documents.
    /// If the message of the API is a list, its items give the reason for each
    /// document, in order, and a document with an empty item has no reason.
    fn scan_events_from_response(
        response: Result<Vec<ScanResult>, ClientError>,
        entries: Vec<SentDocument>,
        payloads: Vec<gitguardian_api::models::document::Document>,
        secret_config: &SecretScanConfig,
    ) -> Vec<ScanEvent> {
        match response {
            Ok(results) => entries
                .into_iter()
                .zip(payloads)
                .zip(results)
                .map(|((SentDocument { origin, kind, key }, payload), result)| {
                    let secrets = Self::secrets(&payload.document, kind, result, secret_config);
                    let (ignored_secrets, secrets) = match secret_config.all_secrets {
                        true => (Vec::new(), secrets),
                        false => secrets
                            .into_iter()
                            .partition(|secret| secret.ignore_reason.is_some()),
                    };
                    ScanEvent::Scanned(Scanned {
                        origin,
                        secrets,
                        ignored_secrets,
                        cache_key: key,
                    })
                })
                .collect(),
            Err(ClientError::Api(
                error @ ApiError::Status {
                    status: StatusCode::BAD_REQUEST,
                    ..
                },
            )) if !error
                .detail()
                .is_some_and(|detail| detail.contains("not found")) =>
            {
                let detail = error.detail().unwrap_or_default().into_owned();
                let reasons: Vec<Option<String>> = match python_list_items(&detail) {
                    Some(items) if !items.is_empty() => items
                        .into_iter()
                        .map(|item| {
                            if is_python_falsy(item) {
                                None
                            } else {
                                Some(item.to_owned())
                            }
                        })
                        .collect(),
                    _ => vec![Some(detail); entries.len()],
                };
                entries
                    .into_iter()
                    .zip(reasons.into_iter().chain(repeat(None)))
                    .map(|(SentDocument { origin, .. }, reason)| {
                        let reason = SkipReason::Rejected(reason);
                        ScanEvent::Skipped(Skipped { origin, reason })
                    })
                    .collect()
            }
            Err(error) => {
                let files: Vec<Origin> = entries
                    .into_iter()
                    .map(|SentDocument { origin, .. }| origin)
                    .collect();
                let error = Self::scan_failure(error, &files);
                vec![ScanEvent::Error { files, error }]
            }
        }
    }

    /// Returns the error of a request for `files` that failed with `error`. An
    /// unreachable server or an error status means that GitGuardian did not scan
    /// the content, except for a rejected token, a used-up quota or a missing source.
    /// The error shows the status and the message of the API, unless it is a page.
    /// An answer that is not JSON, such as the page of a proxy, also means that
    /// GitGuardian did not scan the content. JSON that is not a scan result cannot
    /// be read, and fails the scan.
    fn scan_failure(error: ClientError, files: &[Origin]) -> Error {
        let (status, detail) = match &error {
            ClientError::Ureq(_) => return Cause::NotScanned(error.to_string()).into(),
            ClientError::Api(api_error @ ApiError::Status { status, .. }) => {
                (*status, api_error.detail().unwrap_or_default().into_owned())
            }
            ClientError::Api(ApiError::Deserialize { status, source, .. }) => {
                return match source.classify() {
                    Category::Data => Cause::UnreadableScanResult.into(),
                    _ => Cause::NotScanned(format!("HTTP {}", status.as_u16())).into(),
                };
            }
            _ => return error.into(),
        };
        let mut description = format!("HTTP {}", status.as_u16());
        if !detail.is_empty() && !detail.trim_start().starts_with('<') {
            let words: Vec<&str> = detail.split_whitespace().collect();
            let message: String = words.join(" ").chars().take(100).collect();
            description.push_str(&format!(": {message}"));
        }
        let not_scanned = Error::from(Cause::NotScanned(description));
        match status {
            StatusCode::UNAUTHORIZED if detail.is_empty() => Cause::Unauthorized.into(),
            StatusCode::UNAUTHORIZED => Error::from(Cause::Unauthorized).context(detail),
            StatusCode::FORBIDDEN if detail == "Quota limit reached." => {
                Cause::QuotaLimitReached.into()
            }
            // Before the missing source: a 400 fails with the message of the API,
            // even one that names a source.
            StatusCode::BAD_REQUEST => error.into(),
            _ if detail.contains("Source") && detail.contains("not found") => {
                Cause::SourceNotFound.into()
            }
            StatusCode::FORBIDDEN => not_scanned.context(
                "If this machine is behind a proxy, a firewall or an IP allowlist, check that \
                 it can reach GitGuardian.",
            ),
            StatusCode::PAYLOAD_TOO_LARGE => files.iter().fold(
                not_scanned.context("The request was too large for:"),
                |error, origin| error.context(format!("- {}", origin.name)),
            ),
            _ => not_scanned,
        }
    }
}

/// A document to send to the API, with its metadata.
struct ApiDocument {
    /// Where the document comes from.
    origin: Origin,
    /// The document sent to the API.
    payload: gitguardian_api::models::document::Document,
    /// The key under which a result without secrets is stored, if a cache is used.
    key: Option<CacheKey>,
    /// The size in bytes of the document in the request body.
    size: usize,
    /// What the content of the document is.
    kind: ContentKind,
}

/// What the scanner keeps of a document it sent, to read the response.
struct SentDocument {
    origin: Origin,
    kind: ContentKind,
    /// The key under which a result without secrets is stored, if a cache is used.
    key: Option<CacheKey>,
}

/// An item of the batched input of a scan.
enum Batched {
    /// An event that needs no request.
    Event(ScanEvent),
    /// An error of the input.
    Failed(Error),
    /// Documents to send in one request.
    Batch(Vec<ApiDocument>),
}

/// Returns the text of each item of `text`, if it is a Python list, such as
/// `[{'document': ['file is too big']}, {}]`. The API sends the reasons for
/// rejecting the documents of a request in this form.
fn python_list_items(text: &str) -> Option<Vec<&str>> {
    let inner = text.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut quote = None;
    let mut escaped = false;
    let mut start = 0;
    for (index, character) in inner.char_indices() {
        if let Some(open) = quote {
            match character {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                _ if character == open => quote = None,
                _ => {}
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                items.push(inner[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    let last = inner[start..].trim();
    if !last.is_empty() {
        items.push(last);
    }
    Some(items)
}

/// Returns whether `item`, the text of a Python value, is a value that Python
/// considers false, such as `{}` or `None`.
fn is_python_falsy(item: &str) -> bool {
    matches!(
        item,
        "{}" | "[]" | "()" | "''" | "\"\"" | "None" | "False" | "0" | "0.0"
    )
}

#[cfg(test)]
mod tests {
    use gitguardian_api::ApiConfig;
    use serde_json::json;
    use yare::parameterized;

    use super::*;
    use crate::exit_code::{ExitCode, ExitCodePolicy};
    use crate::scan_pipeline::{ReportScan, Scannable};
    use crate::utils::test_utils::{secret, secret_config, status_error};

    /// GIVEN documents, an input error, and one more document
    /// WHEN they are batched
    /// THEN the error ends the batching, and no document is sent.
    #[test]
    fn an_input_error_ends_the_batching() {
        let scanner = ApiScanner {
            client: Client::new(ApiConfig::new("token").expect("config")),
            limits: ScanLimits::default(),
            workers: NonZeroUsize::MIN,
            scope: CacheKey::new(&[]),
            secret_config: secret_config("version: 2\n", &[]),
            info: ScannerInfo {
                secrets_engine_version: None,
            },
        };
        let document = |name: &str| {
            let origin = Origin {
                name: name.to_string(),
                path: None,
                scan: ReportScan::Command,
            };
            Ok(InputItem::Scannable(Scannable::text(
                origin,
                "content".to_string(),
            )))
        };
        let items = vec![
            document("a"),
            document("b"),
            Err(Cause::Internal.into()),
            document("c"),
        ];

        let batches: Vec<Result<Vec<String>, ()>> = scanner
            .batch_scannables(items.into_iter(), None)
            .map(|batched| match batched {
                Batched::Batch(documents) => Ok(documents
                    .into_iter()
                    .map(|document| document.origin.name)
                    .collect()),
                Batched::Failed(_) => Err(()),
                Batched::Event(_) => panic!("expected no event"),
            })
            .collect();

        assert_eq!(batches, [Err(())]);
    }

    /// GIVEN a secret with or without an incident URL
    /// WHEN the id of its incident is read
    /// THEN it is the last part of the URL.
    #[parameterized(
        known = { Some("https://dashboard.gitguardian.com/workspace/1/incidents/9"), Some(9) },
        unknown = { None, None },
        no_id = { Some("https://dashboard.gitguardian.com/workspace/1/incidents/"), None },
    )]
    fn incident_id_is_read_from_the_url(incident_url: Option<&str>, expected: Option<u32>) {
        let secret = Secret {
            incident_url: incident_url.map(str::to_string),
            ..secret("AWS Keys", "a1")
        };

        assert_eq!(ApiScanner::incident_id(&secret), expected);
    }

    /// GIVEN a response with a secret, a secret of an ignored detector and a known
    /// secret, and `--ignore-known-secrets`
    /// WHEN its events are built, with or without `--all-secrets`
    /// THEN ignored secrets are left out of the secrets of the document unless all
    /// secrets are kept, and every ignored secret has its reason.
    #[parameterized(
        ignored_secrets_aside = {
            &["--ignore-known-secrets"],
            &[("AWS Keys", None)],
            &[
                ("Slack", Some(IgnoreKind::IgnoredDetector)),
                ("GitHub", Some(IgnoreKind::KnownSecret)),
            ]
        },
        all_secrets_kept = {
            &["--ignore-known-secrets", "--all-secrets"],
            &[
                ("AWS Keys", None),
                ("Slack", Some(IgnoreKind::IgnoredDetector)),
                ("GitHub", Some(IgnoreKind::KnownSecret)),
            ],
            &[]
        },
    )]
    fn ignored_secrets_are_left_out_unless_all_are_kept(
        arguments: &[&str],
        kept: &[(&str, Option<IgnoreKind>)],
        ignored: &[(&str, Option<IgnoreKind>)],
    ) {
        let result: ScanResult = serde_json::from_value(json!({
            "policy_break_count": 3,
            "policies": ["Secrets detection"],
            "policy_breaks": [
                { "type": "AWS Keys", "policy": "Secrets detection", "matches": [] },
                { "type": "Slack", "policy": "Secrets detection", "matches": [] },
                {
                    "type": "GitHub",
                    "policy": "Secrets detection",
                    "matches": [],
                    "known_secret": true,
                },
            ],
        }))
        .expect("scan result");
        let origin = Origin {
            name: "config.py".to_string(),
            path: None,
            scan: ReportScan::Command,
        };
        let payload = gitguardian_api::models::document::Document::new("content".to_string());
        let config = secret_config(
            "version: 2\nsecret:\n  ignored_detectors: [Slack]\n",
            arguments,
        );

        let events = ApiScanner::scan_events_from_response(
            Ok(vec![result]),
            vec![SentDocument {
                origin,
                kind: ContentKind::File,
                key: None,
            }],
            vec![payload],
            &config,
        );

        let Some(ScanEvent::Scanned(scanned)) = events.into_iter().next() else {
            panic!("expected one scanned document");
        };
        let kinds = |secrets: &[Secret]| -> Vec<(String, Option<IgnoreKind>)> {
            secrets
                .iter()
                .map(|secret| {
                    let kind = secret.ignore_reason.as_ref().map(|reason| reason.kind);
                    (secret.detector_display_name.clone(), kind)
                })
                .collect()
        };
        let owned = |expected: &[(&str, Option<IgnoreKind>)]| -> Vec<(String, Option<IgnoreKind>)> {
            expected
                .iter()
                .map(|(detector, kind)| (detector.to_string(), *kind))
                .collect()
        };
        assert_eq!(kinds(&scanned.secrets), owned(kept));
        assert_eq!(kinds(&scanned.ignored_secrets), owned(ignored));
    }

    /// GIVEN a request that failed with an error status or without a response
    /// WHEN its events are built
    /// THEN documents the API rejected are skipped, and other failures exit with the
    /// code of the failure as a scan failure.
    #[parameterized(
        rejected_document = { status_error(400, r#"{"detail":"bad document"}"#), None },
        missing_source = {
            status_error(400, r#"{"detail":"Source not found"}"#),
            Some(ExitCode::GenericFailure)
        },
        rejected_token = { status_error(401, ""), Some(ExitCode::UsageFailure) },
        used_up_quota = {
            status_error(403, r#"{"detail":"Quota limit reached."}"#),
            Some(ExitCode::GenericFailure)
        },
        blocked_by_a_firewall = { status_error(403, "<html>"), Some(ExitCode::ServerUnavailable) },
        too_large = { status_error(413, ""), Some(ExitCode::ServerUnavailable) },
        rate_limited = { status_error(429, ""), Some(ExitCode::ServerUnavailable) },
        unavailable = { status_error(503, ""), Some(ExitCode::ServerUnavailable) },
        timed_out = {
            ClientError::Ureq(ureq::Error::Timeout(ureq::Timeout::Global)),
            Some(ExitCode::ServerUnavailable)
        },
    )]
    fn a_failed_request_skips_its_documents_or_fails(
        error: ClientError,
        expected: Option<ExitCode>,
    ) {
        let origin = Origin {
            name: "config.py".to_string(),
            path: None,
            scan: ReportScan::Command,
        };
        let config = secret_config("version: 2\n", &[]);

        let events = ApiScanner::scan_events_from_response(
            Err(error),
            vec![SentDocument {
                origin,
                kind: ContentKind::File,
                key: None,
            }],
            vec![],
            &config,
        );

        let outcome = match events.into_iter().next() {
            Some(ScanEvent::Skipped(_)) => None,
            Some(ScanEvent::Error { error, .. }) => {
                let failures = Cause::ScanFailures(vec![error]);
                Some(
                    ExitCodePolicy::default()
                        .apply(Err(failures.into()))
                        .expect_err("failure")
                        .code,
                )
            }
            _ => panic!("expected one skipped document or one error"),
        };
        assert_eq!(outcome, expected);
    }

    /// GIVEN the message of a request that GitGuardian rejected
    /// WHEN it is read as a Python list
    /// THEN each item keeps its text, and a message that is not a list gives none.
    #[parameterized(
        one_item = { "[{'document': ['file is too big']}]", Some(vec!["{'document': ['file is too big']}"]) },
        empty_item = { "[{}, {'document': ['a, b']}]", Some(vec!["{}", "{'document': ['a, b']}"]) },
        quoted_bracket = { r#"[{'document': ["]'"]}]"#, Some(vec![r#"{'document': ["]'"]}"#]) },
        empty_list = { "[]", Some(vec![]) },
        not_a_list = { "Invalid document", None },
        unbalanced = { "[{'document': ]", None },
    )]
    fn the_items_of_a_python_list_are_read(text: &str, expected: Option<Vec<&str>>) {
        assert_eq!(python_list_items(text), expected);
    }
}
