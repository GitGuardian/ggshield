use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::iter::{from_fn, once};
use std::mem::take;
use std::num::NonZeroUsize;
use std::thread::available_parallelism;

use gg_machine_info::{MachineId, OperatingSystem, User};
use gitguardian_api::api::v1::metadata::RetrieveMetadata;
use gitguardian_api::api::v1::multiscan::MultiScan;
use gitguardian_api::api::v1::scan_create_incidents::ScanCreateIncidents;
use gitguardian_api::api::v1::secret_incident::RetrieveSecretIncident;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use gitguardian_api::models::diff_kind::DiffKind;
use gitguardian_api::models::scan_result::ScanResult;
use gitguardian_api::models::secret_incident::SecretIncident;
use gitguardian_api::models::server_metadata::ServerMetadata;
use gitguardian_client::Error as ClientError;
use gitguardian_client::ureq::Client;
use pariter::IteratorExt;
use serde::Serialize;
use serde_json::Value;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    CacheKey, Document, ExtendedMatch, IgnoreKind, IgnoreReason, InputItem, Origin, ScanCache,
    ScanEvent, ScanInput, ScanLimits, Scanned, ScannerInfo, Secret, SecretScanConfig, SkipReason,
    Skipped, Vault,
};
use crate::services::ApiClient;

/// The limits used when the instance's limits cannot be fetched.
const DEFAULT_LIMITS: ScanLimits = ScanLimits {
    maximum_document_size: 1_048_576,
    maximum_documents_per_scan: 20,
    maximum_payload_size: 2_621_440,
};

/// The size in bytes reserved in a request for the data around the documents.
const SIZE_METADATA_OVERHEAD: usize = 10_240;

/// The longest file name the API accepts, in characters.
const API_PATH_MAX_LENGTH: usize = 256;

/// The size in bytes of the separator between two documents in a request.
const LIST_SEPARATOR_SIZE: usize = 2;

/// The header value sent for an operating system version or a user name that is
/// not known.
const UNKNOWN: &str = "unknown";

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
    /// The headers sent with every scan request of the command.
    headers: HeaderMap,
    /// What the report shows about the scanner.
    info: ScannerInfo,
}

impl ApiScanner {
    /// Returns a scanner that sends its requests with `api_client`, as part of the
    /// command `command_id`. Fetches the limits of the instance, which apply unless
    /// `secret_config` overrides them.
    pub fn new(api_client: ApiClient, secret_config: &SecretScanConfig, command_id: Uuid) -> Self {
        let ApiClient {
            client,
            api_url,
            token,
            secrets_engine_version,
        } = api_client;
        let key = CacheKey::new(&[&api_url.to_string(), &token]);
        let headers = Self::command_headers(command_id);
        let mut limits = client
            .send(&RetrieveMetadata)
            .inspect_err(|error| warn!("the scan limits could not be fetched: {error}"))
            .map_or(DEFAULT_LIMITS, |metadata| ScanLimits::from(&metadata));
        if let Some(size) = secret_config.maximum_document_size {
            limits.maximum_document_size = size.get();
        }
        if let Some(count) = secret_config.maximum_documents_per_scan {
            limits.maximum_documents_per_scan = count.get();
        }

        let processors = available_parallelism().unwrap_or(NonZeroUsize::MIN);
        let workers = processors.min(secret_config.maximum_workers);
        debug!(%command_id, workers, ?limits, "the API scanner is ready");

        Self {
            client,
            limits,
            workers,
            scope: key,
            secret_config: secret_config.clone(),
            headers,
            info: ScannerInfo {
                secrets_engine_version,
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
        let mut headers = self.headers.clone();
        headers.extend(Self::metadata_headers(&input.metadata()));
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

    /// Returns the headers that identify the command, the operating system, the
    /// machine and the user. The machine identifier is left out if it cannot be
    /// determined.
    fn command_headers(command_id: Uuid) -> HeaderMap {
        let OperatingSystem { id, version, .. } = OperatingSystem::current();
        let os_name = if id == "macos" { "darwin" } else { &id };
        let values = [
            (
                "ggshield-version",
                Some(env!("GGSHIELD_VERSION").to_owned()),
            ),
            ("ggshield-command-id", Some(command_id.to_string())),
            ("ggshield-os-name", Some(os_name.to_owned())),
            (
                "ggshield-os-version",
                Some(version.unwrap_or_else(|| UNKNOWN.to_owned())),
            ),
            (
                "ggshield-machine-id",
                MachineId::current().ok().map(|id| id.to_string()),
            ),
            (
                "ggshield-machine-username",
                Some(User::current().name.unwrap_or_else(|| UNKNOWN.to_owned())),
            ),
        ];
        values
            .into_iter()
            .filter_map(|(name, value)| {
                Some((HeaderName::from_static(name), latin1_header_value(&value?)?))
            })
            .collect()
    }

    /// Returns the headers of `metadata`, whose fields are named after their headers.
    /// A field that is not a string or not a valid header is left out.
    fn metadata_headers(metadata: &impl Serialize) -> HeaderMap {
        let Ok(Value::Object(fields)) = serde_json::to_value(metadata) else {
            return HeaderMap::new();
        };
        fields
            .into_iter()
            .filter_map(|(name, value)| {
                let Value::String(value) = value else {
                    return None;
                };
                let name = HeaderName::try_from(name).ok()?;
                Some((name, HeaderValue::try_from(value).ok()?))
            })
            .collect()
    }

    /// Turns `items` into events that need no request and batches of documents to send.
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
        from_fn(move || 'batching: {
            for item in items.by_ref() {
                let item = match item {
                    Ok(item) => item,
                    Err(error) => break 'batching Some(Batched::Failed(error)),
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
        let Document { origin, content } = scannable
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
            entries.push((document.origin, document.key));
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
    fn secrets(content: &str, result: ScanResult, secret_config: &SecretScanConfig) -> Vec<Secret> {
        let lines: Vec<&str> = content.split('\n').collect();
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
                            ExtendedMatch::new(found.match_type, found.r#match, &lines, indices)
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
    fn scan_events_from_response(
        response: Result<Vec<ScanResult>, ClientError>,
        entries: Vec<(Origin, Option<CacheKey>)>,
        payloads: Vec<gitguardian_api::models::document::Document>,
        secret_config: &SecretScanConfig,
    ) -> Vec<ScanEvent> {
        match response {
            Ok(results) => entries
                .into_iter()
                .zip(payloads)
                .zip(results)
                .map(|(((origin, key), payload), result)| {
                    let secrets = Self::secrets(&payload.document, result, secret_config);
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
                let message = error.detail().unwrap_or_default().into_owned();
                entries
                    .into_iter()
                    .map(|(origin, _)| {
                        let reason = SkipReason::Rejected(message.clone());
                        ScanEvent::Skipped(Skipped { origin, reason })
                    })
                    .collect()
            }
            Err(error) => {
                let files: Vec<Origin> = entries.into_iter().map(|(origin, _)| origin).collect();
                let error = Self::scan_failure(error, &files);
                vec![ScanEvent::Error { files, error }]
            }
        }
    }

    /// Returns the error of a request for `files` that failed with `error`. An
    /// unreachable server or an error status means that GitGuardian did not scan
    /// the content, except for a rejected token, a used-up quota or a missing source.
    fn scan_failure(error: ClientError, files: &[Origin]) -> Error {
        let (status, detail) = match &error {
            ClientError::Ureq(_) => return Cause::NotScanned(error.to_string()).into(),
            ClientError::Api(api_error @ ApiError::Status { status, .. }) => {
                (*status, api_error.detail().unwrap_or_default().into_owned())
            }
            _ => return error.into(),
        };
        let not_scanned = Error::from(Cause::NotScanned(status.to_string()));
        match status {
            StatusCode::BAD_REQUEST if detail.contains("Source") => Cause::SourceNotFound.into(),
            StatusCode::BAD_REQUEST => error.into(),
            StatusCode::UNAUTHORIZED => Cause::Unauthorized.into(),
            StatusCode::FORBIDDEN if detail == "Quota limit reached." => {
                Cause::QuotaLimitReached.into()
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

impl From<&ServerMetadata> for ScanLimits {
    fn from(metadata: &ServerMetadata) -> Self {
        let preferences = metadata.secret_scan_preferences;
        Self {
            maximum_document_size: preferences.maximum_document_size as usize,
            maximum_documents_per_scan: preferences.maximum_documents_per_scan as usize,
            maximum_payload_size: metadata.maximum_payload_size() as usize,
        }
    }
}

/// Returns `value` as a header value in latin-1, which is how the server reads
/// headers, or `None` if latin-1 cannot hold it.
fn latin1_header_value(value: &str) -> Option<HeaderValue> {
    let bytes: Option<Vec<u8>> = value
        .chars()
        .map(|character| u8::try_from(character).ok())
        .collect();
    HeaderValue::from_bytes(&bytes?).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use yare::parameterized;

    use super::*;
    use crate::exit_code::{ExitCode, ExitCodePolicy};
    use crate::scan_pipeline::ReportScan;
    use crate::utils::test_utils::{secret, secret_config, status_error};

    /// GIVEN a value with an accent, and a value that latin-1 cannot hold
    /// WHEN the header value is built
    /// THEN the accent is one latin-1 byte, and the other value has no header.
    #[parameterized(
        ascii = { "user", Some(b"user".as_slice()) },
        accent = { "café", Some(b"caf\xe9".as_slice()) },
        outside_latin1 = { "用户", None },
    )]
    fn header_values_are_latin1(value: &str, expected: Option<&[u8]>) {
        let header = latin1_header_value(value);

        assert_eq!(header.as_ref().map(HeaderValue::as_bytes), expected);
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
            vec![(origin, None)],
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
    /// code of the failure.
    #[parameterized(
        rejected_document = { status_error(400, r#"{"detail":"bad document"}"#), None },
        missing_source = {
            status_error(400, r#"{"detail":"Source not found"}"#),
            Some(ExitCode::GenericFailure)
        },
        rejected_token = { status_error(401, ""), Some(ExitCode::AuthenticationFailure) },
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
            vec![(origin, None)],
            vec![],
            &config,
        );

        let outcome = match events.into_iter().next() {
            Some(ScanEvent::Skipped(_)) => None,
            Some(ScanEvent::Error { error, .. }) => {
                Some(ExitCodePolicy::default().apply_to(&Err(error)))
            }
            _ => panic!("expected one skipped document or one error"),
        };
        assert_eq!(outcome, expected);
    }
}
