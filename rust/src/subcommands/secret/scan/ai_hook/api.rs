//! `POST /v1/multiscan`, the instance limits that decide how a scan is split, and
//! the other requests of the hook.
//!
//! Detection is entirely server-side: this module ships bytes and interprets a
//! verdict. There is no detector, no regex and no rule here.

use gg_url::ApiUrl;
use gitguardian_api::{ApiCall, ApiConfig};
use serde::Deserialize;
use serde_json::{Value, json};
use ureq::{RequestBuilder, RequestExt};

use crate::error::{Cause, ENROLL_AGAIN, Error};
use crate::services::MACHINE_MISMATCH_DETAIL;
use crate::subcommands::secret::scan::ai_hook::config::{
    self, Config, Limits, SIZE_METADATA_OVERHEAD,
};
use crate::subcommands::secret::scan::ai_hook::hash::sha256_hex;
use crate::subcommands::secret::scan::ai_hook::machine::Header;
use crate::subcommands::secret::scan::ai_hook::shadow::Findings;
use crate::subcommands::secret::scan::ai_hook::user_config::{
    DEFAULT_API_TIMEOUT, MAX_API_TIMEOUT, MIN_API_TIMEOUT, SecretConfig,
};

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("the GitGuardian server did not answer")]
    Transport(#[source] ureq::Error),
    #[error(
        "the GitGuardian API answered with HTTP {status}{}",
        detail_suffix(.detail.as_deref())
    )]
    Status { status: u16, detail: Option<String> },
}

fn detail_suffix(detail: Option<&str>) -> String {
    detail
        .map(|detail| format!(": {detail}"))
        .unwrap_or_default()
}

/// `_API_PATH_MAX_LENGTH` in secret_scanner.py.
const API_PATH_MAX_LENGTH: usize = 256;
const MACHINE_ID_HEADER: &str = "GGShield-Machine-Id";
/// The `exclude_code` of a secret whose detector an admin turned off for AI hooks.
const AI_HOOK_DETECTOR_DISABLED: &str = "ai_hook_detector_disabled";
/// How long to wait for the API to answer. `_resolve_timeout()` in
/// core/client.py: the environment variable wins over the config file. Where
/// Python refuses an unusable value, the hook ignores it and carries on: it
/// must never block an agent over a mistyped setting.
pub(super) fn timeout_secs(config: &Config) -> u64 {
    resolve_timeout(config.api_timeout.as_deref(), config.user.api_timeout)
}

fn resolve_timeout(from_env: Option<&str>, configured: u64) -> u64 {
    let in_range = |value: &u64| (MIN_API_TIMEOUT..=MAX_API_TIMEOUT).contains(value);
    from_env
        .and_then(|raw| raw.trim().parse().ok())
        .filter(in_range)
        .or(Some(configured).filter(in_range))
        .unwrap_or(DEFAULT_API_TIMEOUT)
}

/// `_RETRY_STATUS_FORCELIST` and `RetryProfile.DEFAULT` in core/client.py:
/// `urllib3.Retry(total=5, backoff_factor=0.5, backoff_max=8)`, which sleeps 0, 1,
/// 2, 4, 8 s before its five retries. A single 503 must not fail an event open.
///
/// No jitter: urllib3's exists to spread a fleet of clients, and this is one
/// process making one request.
const RETRY_STATUSES: [u16; 3] = [502, 503, 504];
const RETRY_BACKOFF_SECS: [u64; 5] = [0, 1, 2, 4, 8];

pub struct Document {
    pub content: String,
    pub filename: String,
}

/// One document's verdict, as `Result.from_scan_result()` splits it: `secrets`
/// decides the block, while `filtered_out` (Python's
/// `ignored_secrets_count_by_kind`) says whether an empty `secrets` is the API's
/// answer or this project's ignore rules. The latter must not be cached.
pub struct DocumentResult {
    pub secrets: Vec<Secret>,
    pub filtered_out: usize,
    pub shadow: Findings,
}

/// How far the API got in checking whether a secret still works
/// (`translate_validity()`). An id we do not know is kept as text: the server can
/// add one.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Validity {
    Unknown,
    CannotCheck,
    NoChecker,
    FailedToCheck,
    NotChecked,
    Invalid,
    Valid,
    #[serde(untagged)]
    Other(String),
}

impl Validity {
    /// The plain words the block message uses for the validity.
    pub fn label(&self) -> String {
        match self {
            Validity::Unknown => "GitGuardian does not know whether it works",
            Validity::CannotCheck | Validity::NoChecker => {
                "GitGuardian cannot check whether it works"
            }
            Validity::FailedToCheck => "GitGuardian failed to check whether it works",
            Validity::NotChecked => "GitGuardian has not checked whether it works",
            Validity::Invalid => "it does not work",
            Validity::Valid => "it works",
            Validity::Other(raw) => return raw.to_lowercase(),
        }
        .to_string()
    }
}

/// A `PolicyBreak` reduced to the fields the hook message actually reads.
#[derive(Debug, Deserialize)]
pub struct Secret {
    // The wire field is `type`; `break_type` is pygitguardian's internal name for
    // it (PolicyBreakSchema, data_key="type").
    #[serde(rename = "type")]
    pub detector_display_name: String,
    #[serde(default)]
    pub validity: Option<Validity>,
    #[serde(default)]
    pub known_secret: bool,
    #[serde(default)]
    pub incident_url: Option<String>,
    #[serde(default)]
    pub matches: Vec<Match>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Match {
    #[serde(rename = "match")]
    pub value: String,
    // Needed for the ignore sha, which hashes "<match>,<match_type>" pairs
    // sorted by match_type. The wire field is `type`.
    #[serde(rename = "type")]
    pub match_type: String,
    // Character indices into the document, `index_end` inclusive.
    #[serde(default, deserialize_with = "position")]
    pub index_start: Option<usize>,
    #[serde(default, deserialize_with = "position")]
    pub index_end: Option<usize>,
}

/// A position the message cannot use reads as absent: failing the whole response
/// over it would let the event through unscanned.
fn position<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<usize>, D::Error> {
    Ok(Option::<Value>::deserialize(deserializer)?
        .and_then(|value| value.as_u64())
        .and_then(|n| usize::try_from(n).ok()))
}

#[derive(Debug, Deserialize)]
struct RawPolicyBreak {
    policy: String,
    #[serde(default)]
    is_excluded: bool,
    #[serde(default)]
    exclude_code: Option<String>,
    #[serde(default)]
    detector_group_name: Option<String>,
    #[serde(default)]
    diff_kind: Option<String>,
    #[serde(flatten)]
    secret: Secret,
}

#[derive(Debug, Deserialize)]
struct ScanResult {
    #[serde(default)]
    policy_breaks: Vec<RawPolicyBreak>,
}

/// `get_ignore_sha()`: sha256 over the policy break's matches rendered as
/// "<match>,<match_type>", stably sorted by match_type. Users paste this value
/// into `ignored_matches`, so it has to hash identically.
pub(crate) fn ignore_sha(matches: &[Match]) -> String {
    let mut sorted: Vec<&Match> = matches.iter().collect();
    sorted.sort_by(|a, b| a.match_type.cmp(&b.match_type));
    let hashable: String = sorted
        .iter()
        .map(|m| format!("{},{}", m.value, m.match_type))
        .collect();
    sha256_hex(&hashable)
}

/// `is_in_ignored_matches()`. An entry in `ignored_matches` is either the
/// ignore sha of the whole policy break or one of its literal match values.
fn is_in_ignored_matches(pb: &RawPolicyBreak, ignored: &[String]) -> bool {
    if !pb.policy.eq_ignore_ascii_case("secrets detection") {
        return true;
    }
    ignored.contains(&ignore_sha(&pb.secret.matches))
        || pb.secret.matches.iter().any(|m| ignored.contains(&m.value))
}

/// `compute_ignore_reason()`, in Python's branch order.
fn is_ignored(pb: &RawPolicyBreak, secret_config: &SecretConfig) -> bool {
    // Secrets that were removed rather than introduced.
    if matches!(pb.diff_kind.as_deref(), Some("deletion") | Some("context")) {
        return true;
    }
    // Excluded by the dashboard.
    if pb.is_excluded {
        return true;
    }
    if is_in_ignored_matches(pb, &secret_config.ignored_matches) {
        return true;
    }
    if secret_config
        .ignored_detectors
        .contains(&pb.secret.detector_display_name)
    {
        return true;
    }
    secret_config.ignore_known_secrets && pb.secret.known_secret
}

/// `Result.from_scan_result()`: drop the ignored breaks — unless `all_secrets`
/// is set, in which case they are kept and therefore still block. A local option
/// cannot restore a detector that an admin turned off for AI hooks.
fn keep(pb: &RawPolicyBreak, secret_config: &SecretConfig) -> bool {
    if pb.exclude_code.as_deref() == Some(AI_HOOK_DETECTOR_DISABLED) {
        return false;
    }
    secret_config.all_secrets || !is_ignored(pb, secret_config)
}

/// This instance's scan limits, resolved once per run and memoised on the
/// `Config`. Sending a document or a batch the instance would reject earns a 400,
/// i.e. the whole event fails open unscanned. In order:
///
/// 1. `GG_MAX_DOC_SIZE` / `GG_MAX_DOCS`, handled by the accessors below.
/// 2. This hook's own limits cache, which step 4 fills.
/// 3. ggshield's auth-check cache, read-only to us (see `store_instance_limits`).
/// 4. One `/v1/metadata` fetch, whose answer is written back to step 2.
/// 5. The compiled-in defaults, on any failure.
///
/// Deferred until a document is about to be scanned, so an invocation that scans
/// nothing reads neither a cache file nor the network.
fn limits(config: &Config) -> Limits {
    *config.limits.get_or_init(|| resolve_limits(config))
}

fn resolve_limits(config: &Config) -> Limits {
    let default = Limits::default();
    // No token means no scan either, and both caches are keyed on it.
    let Ok(token) = config.token() else {
        return default;
    };
    if let Some(limits) = config::cached_instance_limits(&config.api_url, token) {
        return limits;
    }
    if let Some(cached) = config::cached_limits(&config.api_url, token) {
        return Limits {
            maximum_document_size: positive(cached.maximum_document_size)
                .unwrap_or(default.maximum_document_size),
            maximum_documents_per_scan: positive(cached.maximum_documents_per_scan)
                .unwrap_or(default.maximum_documents_per_scan),
            maximum_payload_size: positive(cached.maximum_payload_size)
                .map(net_payload_size)
                .unwrap_or(default.maximum_payload_size),
        };
    }
    let Some(body) = fetch_metadata(config) else {
        return default;
    };
    let limits = Limits {
        maximum_document_size: positive_at(
            &body,
            "secret_scan_preferences",
            "maximum_document_size",
        )
        .unwrap_or(default.maximum_document_size),
        maximum_documents_per_scan: positive_at(
            &body,
            "secret_scan_preferences",
            "maximum_documents_per_scan",
        )
        .unwrap_or(default.maximum_documents_per_scan),
        maximum_payload_size: positive_at(&body, "preferences", "general__maximum_payload_size")
            .map(net_payload_size)
            .unwrap_or(default.maximum_payload_size),
    };
    config::store_instance_limits(&config.api_url, token, limits);
    limits
}

/// The advertised ceiling covers the whole request; document bytes get what is
/// left once the framing is accounted for, as secret_scanner.py does.
fn net_payload_size(advertised: usize) -> usize {
    advertised.saturating_sub(SIZE_METADATA_OVERHEAD)
}

fn positive(value: Option<usize>) -> Option<usize> {
    value.filter(|value| *value > 0)
}

fn positive_at(body: &Value, parent: &str, key: &str) -> Option<usize> {
    let value = body.get(parent)?.get(key)?.as_u64()?;
    (value > 0).then_some(value as usize)
}

fn env_usize(key: &str) -> Option<usize> {
    std::env::var(key).ok()?.trim().parse().ok()
}

/// Returns `request` with the machine ID that the token of `config` is bound to, if
/// it is a machine token.
fn with_bound_machine_id<Body>(
    request: RequestBuilder<Body>,
    config: &Config,
) -> RequestBuilder<Body> {
    match config.bound_machine_id() {
        Some(machine_id) => request.header(MACHINE_ID_HEADER, machine_id),
        None => request,
    }
}

fn fetch_metadata(config: &Config) -> Option<Value> {
    let url = format!("{}/v1/metadata", config.api_url);
    let request = config
        .agent()
        .ok()?
        .get(&url)
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(timeout_secs(config))))
        .http_status_as_error(true)
        .build()
        .header("Authorization", format!("Token {}", config.token().ok()?));
    let mut response = with_bound_machine_id(request, config).call().ok()?;
    response.body_mut().read_json().ok()
}

/// This instance's per-document ceiling; a document over it is skipped rather
/// than sent, as `_start_scans()` does.
pub fn max_document_size(config: &Config) -> usize {
    env_usize("GG_MAX_DOC_SIZE").unwrap_or_else(|| limits(config).maximum_document_size)
}

/// How many documents this instance accepts in one scan.
pub fn max_documents_per_scan(config: &Config) -> usize {
    env_usize("GG_MAX_DOCS").unwrap_or_else(|| limits(config).maximum_documents_per_scan)
}

/// How many document bytes this instance accepts in one scan, all documents
/// together.
pub fn max_payload_size(config: &Config) -> usize {
    limits(config).maximum_payload_size
}

/// `os.path.basename()`: everything after the last separator, and the platform
/// decides what a separator is. Splitting on `/` alone sent a full `C:\...` path
/// to the API — the one thing `filename_only` exists to prevent.
fn basename(path: &str) -> &str {
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    match path.rfind(separators) {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

pub(crate) fn document_json(config: &Config, doc: &Document) -> Value {
    // `_document_filename()`: basename first when `filename_only` is
    // set, then truncated to the LAST 256 characters.
    let filename = if config.user.secret.filename_only {
        let base = basename(&doc.filename);
        if base.is_empty() { &doc.filename } else { base }
    } else {
        &doc.filename
    };
    let length = filename.chars().count();
    let filename: String = filename
        .chars()
        .skip(length.saturating_sub(API_PATH_MAX_LENGTH))
        .collect();
    // `replace_0_bytes()` in pygitguardian's DocumentSchema: the API
    // rejects a NUL byte with a 400, which fails the whole event open.
    // `\u0000` and `\u001a` encode to the same size, so no size accounting moves.
    let document = doc.content.replace('\0', "\u{1a}");
    // Field order and the null `location` are pygitguardian's
    // DocumentSchema.
    json!({"filename": filename, "document": document, "location": null})
}

/// `_document_payload_size()`: what `doc` adds to the request body. The API caps
/// the JSON body, and escaping makes it up to 6x the raw content.
pub fn encoded_size(config: &Config, doc: &Document) -> usize {
    let separator_size = 1; // "," between array items
    document_json(config, doc).to_string().len() + separator_size
}

pub fn multiscan<'a>(
    config: &Config,
    agent: crate::subcommands::secret::scan::ai_hook::payload::Agent,
    extra_headers: &[Header],
    documents: impl IntoIterator<Item = &'a Document>,
) -> Result<Vec<DocumentResult>, Error> {
    let payload: Vec<Value> = documents
        .into_iter()
        .map(|doc| document_json(config, doc))
        .collect();
    let body = Value::Array(payload).to_string();

    let (status, text) = send_with_retries(config, agent, extra_headers, &body)?;
    if status != 200 {
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_string));
        let machine_token = config.bound_machine_id().is_some();
        return Err(match status {
            401 | 403 if !machine_token => Cause::Unauthorized.into(),
            401 => Error::from(Cause::NoUsableMachineToken)
                .context("GitGuardian rejected the machine access token of this machine.")
                .context(ENROLL_AGAIN),
            403 if detail.as_deref() == Some(MACHINE_MISMATCH_DETAIL) => {
                Cause::MachineMismatch.into()
            }
            _ => ApiError::Status { status, detail }.into(),
        });
    }

    let results: Vec<ScanResult> =
        serde_json::from_str(&text).map_err(Cause::UnexpectedResponse)?;

    Ok(results
        .into_iter()
        .map(|result| {
            split_result(
                result,
                &config.user.secret,
                config.shadow_detector.as_deref(),
            )
        })
        .collect())
}

/// POST the batch, retrying the statuses ggshield retries. Returns the final
/// status and body.
fn send_with_retries(
    config: &Config,
    agent: crate::subcommands::secret::scan::ai_hook::payload::Agent,
    extra_headers: &[Header],
    body: &str,
) -> Result<(u16, String), Error> {
    with_retries(|| send_once(config, agent, extra_headers, body))
}

/// Sends a request until it gets a status ggshield does not retry, or the
/// retries are spent. Returns the final status and body.
fn with_retries(
    mut send: impl FnMut() -> Result<(u16, String), Error>,
) -> Result<(u16, String), Error> {
    let mut answer = send();
    for backoff in RETRY_BACKOFF_SECS {
        match &answer {
            Ok((status, _)) if RETRY_STATUSES.contains(status) => {}
            _ => break,
        }
        std::thread::sleep(std::time::Duration::from_secs(backoff));
        answer = send();
    }
    answer
}

/// Sends `call` with the retries of every request, and returns its answer. The
/// error is the status of an answer `call` does not expect, or `None` when no
/// answer came back.
///
/// Python sends these requests with the headers of its API client only, so the
/// scan's telemetry headers are left out.
pub fn send_call<C: ApiCall>(config: &Config, call: &C) -> Result<C::Output, Option<u16>> {
    let api_url: ApiUrl = config.api_url.parse().map_err(|_| None)?;
    let token = config.token().map_err(|_| None)?;
    let api_config = ApiConfig::with_api_url(token, &api_url).map_err(|_| None)?;
    let (status, text) =
        with_retries(|| send_call_once(config, &api_config, call)).map_err(|_| None)?;
    let response = ureq::http::Response::builder()
        .status(status)
        .body(text.into_bytes().into())
        .map_err(|_| Some(status))?;
    call.parse(response).map_err(|_| Some(status))
}

fn send_call_once<C: ApiCall>(
    config: &Config,
    api_config: &ApiConfig,
    call: &C,
) -> Result<(u16, String), Error> {
    let mut request = call
        .build(api_config)
        .map_err(|_| Cause::Internal)?
        .map(|body| body.to_vec());
    let headers = request.headers_mut();
    headers.insert(
        ureq::http::header::USER_AGENT,
        ureq::http::HeaderValue::from_static(concat!("ggshield-hook/", env!("GGSHIELD_VERSION"))),
    );
    if let Some(machine_id) = config
        .bound_machine_id()
        .and_then(|machine_id| ureq::http::HeaderValue::from_str(machine_id).ok())
    {
        headers.insert(MACHINE_ID_HEADER, machine_id);
    }
    let agent = config.agent()?;
    let mut response = request
        .with_agent(&agent)
        .configure()
        .timeout_global(Some(std::time::Duration::from_secs(timeout_secs(config))))
        .http_status_as_error(false)
        .run()
        .map_err(ApiError::Transport)?;
    let status = response.status().as_u16();
    let text = response
        .body_mut()
        .read_to_string()
        .map_err(ApiError::Transport)?;
    Ok((status, text))
}

fn send_once(
    config: &Config,
    agent: crate::subcommands::secret::scan::ai_hook::payload::Agent,
    extra_headers: &[Header],
    body: &str,
) -> Result<(u16, String), Error> {
    let url = format!("{}/v1/multiscan?all_secrets=True", config.api_url);
    let request = config
        .agent()?
        .post(&url)
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(timeout_secs(config))))
        // ureq turns any 4xx/5xx into an `Err` by default, which made the 401
        // branch below dead code: an expired token said "could not scan" instead
        // of "run ggshield auth login", and a 503 could not be recognised either.
        .http_status_as_error(false)
        .build()
        .header("Authorization", format!("Token {}", config.token()?))
        .header("Content-Type", "application/json")
        // Telemetry ggshield sends on every scan.
        .header("mode", "ai_hook")
        .header("GGShield-Agent-Name", agent.name())
        .header("GGShield-Command-Path", "ggshield secret scan ai-hook")
        .header("GGShield-Version", env!("GGSHIELD_VERSION"))
        .header(
            "User-Agent",
            concat!("ggshield-hook/", env!("GGSHIELD_VERSION")),
        );
    let machine_id = config.bound_machine_id();
    let request = extra_headers
        .iter()
        .filter(|(name, _)| machine_id.is_none() || *name != MACHINE_ID_HEADER)
        .fold(request, |request, (name, value)| {
            request.header(*name, value)
        });
    let mut response = with_bound_machine_id(request, config)
        .send(body)
        .map_err(ApiError::Transport)?;

    let status = response.status().as_u16();
    let text = response
        .body_mut()
        .read_to_string()
        .map_err(ApiError::Transport)?;
    Ok((status, text))
}

/// What the breaks of one document say about `detector`. Read before the breaks with
/// the same matches are merged, as one of another detector would still block.
fn shadow_findings(
    policy_breaks: &[RawPolicyBreak],
    secret_config: &SecretConfig,
    detector: &str,
) -> Findings {
    let mut findings = Findings::default();
    for pb in policy_breaks {
        let of_detector = pb.detector_group_name.as_deref() == Some(detector);
        match (of_detector, keep(pb, secret_config)) {
            (true, true) => {
                findings.surfaced = true;
                findings.known_positive |=
                    pb.secret.known_secret || matches!(pb.secret.validity, Some(Validity::Valid));
            }
            (true, false) => findings.excluded = true,
            (false, true) => findings.other_blocker = true,
            (false, false) => {}
        }
    }
    findings
}

fn split_result(
    result: ScanResult,
    secret_config: &SecretConfig,
    shadow_detector: Option<&str>,
) -> DocumentResult {
    let shadow = shadow_detector
        .map(|detector| shadow_findings(&result.policy_breaks, secret_config, detector))
        .unwrap_or_default();
    let total = result.policy_breaks.len();
    let secrets: Vec<Secret> = result
        .policy_breaks
        .into_iter()
        .filter(|pb| keep(pb, secret_config))
        .map(|pb| pb.secret)
        .collect();
    let filtered_out = total - secrets.len();
    // One document can hold the same value twice (a Claude Code Edit output has
    // the file and its diff); that is one secret to report, keyed like
    // `ignored_matches`.
    let mut seen = std::collections::HashSet::new();
    let secrets = secrets
        .into_iter()
        .filter(|secret| seen.insert(ignore_sha(&secret.matches)))
        .collect();
    DocumentResult {
        filtered_out,
        secrets,
        shadow,
    }
}

#[cfg(test)]
mod tests {

    /// GIVEN a config timeout and an environment value
    /// WHEN the request timeout is resolved
    /// THEN the environment wins, and an unusable value on either side is
    /// ignored rather than failing the hook
    #[test]
    fn the_timeout_follows_the_same_order_as_python() {
        assert_eq!(resolve_timeout(None, 300), 300);
        assert_eq!(resolve_timeout(Some("240"), 300), 240);
        assert_eq!(resolve_timeout(Some(" 240 "), 300), 240);

        for unusable in ["not-a-number", "0", "3601", ""] {
            assert_eq!(
                resolve_timeout(Some(unusable), 300),
                300,
                "for {unusable:?}"
            );
        }

        // Nothing usable anywhere falls back to the shared default.
        assert_eq!(resolve_timeout(Some("0"), 0), DEFAULT_API_TIMEOUT);
    }
    use super::*;

    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::subcommands::secret::scan::ai_hook::error::warning;

    /// GIVEN the version this binary reports in `GGShield-Version` and `User-Agent`
    /// WHEN it is compared with ggshield's `__version__`
    /// THEN they are the same string, so the dashboard cannot attribute a
    /// native-hook scan to a version that was never released.
    #[test]
    fn the_reported_version_is_ggshields_own() {
        let init = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ggshield/__init__.py");
        let source = std::fs::read_to_string(&init).expect("ggshield/__init__.py");
        let assignment = format!("__version__ = \"{}\"", env!("GGSHIELD_VERSION"));
        assert!(
            source.contains(&assignment),
            "reported {} is not the {} in {}",
            env!("GGSHIELD_VERSION"),
            "__version__",
            init.display()
        );
    }

    /// A localhost `/v1/metadata` responder, and the count of requests it served.
    fn metadata_api() -> (String, Arc<AtomicUsize>) {
        const BODY: &str = r#"{"preferences": {"general__maximum_payload_size": 1000000}, "secret_scan_preferences": {"maximum_document_size": 4096, "maximum_documents_per_scan": 5}}"#;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let hits = Arc::new(AtomicUsize::new(0));
        let served = Arc::clone(&hits);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                served.fetch_add(1, Ordering::SeqCst);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                    BODY.len()
                );
            }
        });
        (url, hits)
    }

    fn config_for(api_url: String) -> Config {
        Config::with_token(api_url, "token".into(), Default::default())
    }

    /// A `/v1/multiscan` responder that answers a scripted list of statuses, and
    /// the bodies it was POSTed. The last status repeats once the script runs out.
    fn scan_api(statuses: Vec<u16>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&bodies);
        std::thread::spawn(move || {
            for (index, mut stream) in listener.incoming().flatten().enumerate() {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                let mut length = 0usize;
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut raw = vec![0u8; length];
                let _ = reader.read_exact(&mut raw);
                recorded
                    .lock()
                    .expect("lock")
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let status = *statuses
                    .get(index)
                    .or_else(|| statuses.last())
                    .unwrap_or(&200);
                let body = if status == 200 {
                    r#"[{"policy_breaks": []}]"#.to_string()
                } else {
                    r#"{"detail": "nope"}"#.to_string()
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (url, bodies)
    }

    fn scan_one(config: &Config, content: &str) -> Result<Vec<DocumentResult>, Error> {
        multiscan(
            config,
            crate::subcommands::secret::scan::ai_hook::payload::Agent::Claude,
            &crate::subcommands::secret::scan::ai_hook::machine::headers(
                config.user.endpoint_registration_opt_out,
            ),
            [&Document {
                content: content.into(),
                filename: "a.env".into(),
            }],
        )
    }

    /// GIVEN a document carrying a NUL byte
    /// WHEN it is sent
    /// THEN the NUL is replaced with the ASCII substitute, as pygitguardian's
    /// `replace_0_bytes()` does — the raw byte earns a 400 and fails the event open.
    #[test]
    fn nul_bytes_never_reach_the_api() {
        let (url, bodies) = scan_api(vec![200]);
        let config = config_for(url);

        scan_one(&config, "TOKEN=a\0b").expect("scan");

        let sent = bodies.lock().expect("lock")[0].clone();
        assert!(!sent.contains("\\u0000"), "{sent}");
        assert!(sent.contains("\\u001a"), "{sent}");
    }

    /// GIVEN an instance answering 503 twice before it answers
    /// WHEN a batch is scanned
    /// THEN it is retried rather than failing the event open, as
    /// `RetryProfile.DEFAULT` does.
    #[test]
    fn a_retryable_status_is_retried() {
        let (url, bodies) = scan_api(vec![503, 502, 200]);
        let config = config_for(url);

        let results = scan_one(&config, "nothing here").expect("scan");

        assert_eq!(results.len(), 1);
        assert_eq!(bodies.lock().expect("lock").len(), 3);
    }

    /// GIVEN an instance rejecting the token
    /// WHEN a batch is scanned
    /// THEN the user is told to log in, and the request is not retried.
    #[test]
    fn an_unauthorised_scan_reports_an_auth_failure() {
        let (url, bodies) = scan_api(vec![401]);
        let config = config_for(url);

        let Err(error) = scan_one(&config, "nothing here") else {
            panic!("a 401 must not look like a clean scan");
        };

        let message = crate::subcommands::secret::scan::ai_hook::error::warning(&error);
        assert!(
            message.contains("could not authenticate") && message.contains("auth login"),
            "{message}"
        );
        assert_eq!(bodies.lock().expect("lock").len(), 1);
    }

    /// GIVEN a config with a machine token and an instance rejecting the token
    /// WHEN a batch is scanned
    /// THEN the user is told to enroll the machine again, not to log in.
    #[test]
    fn a_rejected_machine_token_reports_the_enrollment() {
        let (url, _) = scan_api(vec![401]);
        let config = Config::with_machine_token(url, "bound-machine");

        let Err(error) = scan_one(&config, "nothing here") else {
            panic!("a 401 must not look like a clean scan");
        };

        let message = warning(&error);
        assert!(
            message.contains("machine access token")
                && message.contains("machine enroll")
                && !message.contains("auth login"),
            "{message}"
        );
    }

    /// GIVEN a config with a machine token and an instance that answers 403 for
    /// another reason than the machine binding
    /// WHEN a batch is scanned
    /// THEN the warning names the answer of the API and advises neither a new
    /// enrollment nor a login.
    #[test]
    fn a_403_for_a_machine_token_is_not_a_rejected_token() {
        let (url, _) = scan_api(vec![403]);
        let config = Config::with_machine_token(url, "bound-machine");

        let Err(error) = scan_one(&config, "nothing here") else {
            panic!("a 403 must not look like a clean scan");
        };

        let message = warning(&error);
        assert!(
            message.contains("HTTP 403")
                && !message.contains("machine enroll")
                && !message.contains("auth login"),
            "{message}"
        );
    }

    /// A clean `/v1/multiscan` responder that keeps each request's raw head, as
    /// bytes: a latin-1 header value is not UTF-8.
    fn head_api() -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let heads = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&heads);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut head = Vec::new();
                let mut length = 0usize;
                let mut line = Vec::new();
                while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                    if line == b"\r\n" {
                        break;
                    }
                    let text = String::from_utf8_lossy(&line).to_ascii_lowercase();
                    if let Some(value) = text.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    head.extend_from_slice(&line);
                    line.clear();
                }
                let _ = reader.read_exact(&mut vec![0u8; length]);
                recorded.lock().expect("lock").push(head);
                let body = r#"[{"policy_breaks": []}]"#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (url, heads)
    }

    fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a [u8]> {
        let prefix = format!("{}:", name.to_ascii_lowercase());
        head.split(|&b| b == b'\n').find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .starts_with(prefix.as_bytes())
                .then(|| line[prefix.len()..].trim_ascii())
        })
    }

    /// GIVEN a scan from a config that opted out of endpoint registration
    /// WHEN it reaches the API
    /// THEN it carries the machine id and username, and no hostname.
    #[test]
    fn a_scan_sends_the_machine_identity() {
        let (url, heads) = head_api();
        let mut config = config_for(url);
        config.user.endpoint_registration_opt_out = true;

        scan_one(&config, "nothing to see").expect("scan");

        let head = heads.lock().expect("lock")[0].clone();
        let id = header(&head, "GGShield-Machine-Id").expect("machine id");
        assert!(!id.is_empty());
        assert!(header(&head, "GGShield-Machine-Username").is_some());
        assert_eq!(header(&head, "GGShield-Machine-Hostname"), None);
    }

    /// GIVEN a config with a machine token
    /// WHEN a scan reaches the API with the identity headers of this machine
    /// THEN it carries the machine ID of the token, once, and not the ID of this
    /// machine.
    #[test]
    fn a_scan_with_a_machine_token_sends_the_machine_id_of_the_token() {
        let (url, heads) = head_api();
        let config = Config::with_machine_token(url, "bound-machine");

        scan_one(&config, "nothing to see").expect("scan");

        let head = heads.lock().expect("lock")[0].clone();
        let ids: Vec<&[u8]> = head
            .split(|byte| *byte == b'\n')
            .filter(|line| {
                line.to_ascii_lowercase()
                    .starts_with(b"ggshield-machine-id:")
            })
            .map(|line| line[b"ggshield-machine-id:".len()..].trim_ascii())
            .collect();
        assert_eq!(ids, [&b"bound-machine"[..]]);
        assert!(header(&head, "GGShield-Machine-Username").is_some());
    }

    /// GIVEN a header value with an accent, encoded as latin-1
    /// WHEN the HTTP client sends it
    /// THEN the server receives the single latin-1 byte, so it reads `Clément`
    /// once and spelled right, and the request still succeeds.
    #[test]
    fn a_latin1_header_value_reaches_the_server_as_latin1() {
        let (url, heads) = head_api();
        let value = ureq::http::HeaderValue::from_bytes(b"Cl\xe9ment").expect("value");

        let response = ureq::get(&url)
            .header("GGShield-Machine-Username", value)
            .call()
            .expect("request");

        assert_eq!(response.status().as_u16(), 200);
        let head = heads.lock().expect("lock")[0].clone();
        assert_eq!(
            header(&head, "GGShield-Machine-Username"),
            Some(&b"Cl\xe9ment"[..])
        );
    }

    /// GIVEN a status the API returns for a bad request
    /// WHEN a batch is scanned
    /// THEN its `detail` is reported once, with no retry.
    #[test]
    fn a_client_error_is_reported_without_retrying() {
        let (url, bodies) = scan_api(vec![400]);
        let config = config_for(url);

        let Err(error) = scan_one(&config, "nothing here") else {
            panic!("a 400 must not look like a clean scan");
        };

        assert!(
            matches!(
                error.cause(),
                Cause::ServerUnavailable(ApiError::Status { status: 400, detail: Some(detail) })
                    if detail == "nope"
            ),
            "{error:?}"
        );
        assert_eq!(bodies.lock().expect("lock").len(), 1);
    }

    /// GIVEN a path in each platform's spelling
    /// WHEN its basename is taken for `filename_only`
    /// THEN the platform's own separators are honoured, so no local path leaks.
    #[test]
    fn basename_honours_the_platform_separators() {
        assert_eq!(basename("/home/user/creds.env"), "creds.env");
        assert_eq!(basename("creds.env"), "creds.env");
        assert_eq!(basename("/home/user/"), "");
        if cfg!(windows) {
            assert_eq!(basename(r"C:\Users\me\creds.env"), "creds.env");
            assert_eq!(basename(r"C:/Users/me\creds.env"), "creds.env");
        } else {
            // A backslash is an ordinary filename character on POSIX.
            assert_eq!(basename(r"C:\Users\me\creds.env"), r"C:\Users\me\creds.env");
        }
    }

    /// GIVEN `filename_only` and a full path in the platform's spelling
    /// WHEN the document is sent
    /// THEN only the basename reaches the API.
    #[test]
    fn filename_only_sends_no_local_path() {
        let (url, bodies) = scan_api(vec![200]);
        let mut user =
            crate::subcommands::secret::scan::ai_hook::user_config::UserConfig::default();
        user.secret.filename_only = true;
        let config = Config::with_token(url, "token".into(), user);
        let path = if cfg!(windows) {
            r"C:\Users\me\secrets\creds.env"
        } else {
            "/home/me/secrets/creds.env"
        };

        multiscan(
            &config,
            crate::subcommands::secret::scan::ai_hook::payload::Agent::Claude,
            &[],
            [&Document {
                content: "nothing here".into(),
                filename: path.into(),
            }],
        )
        .expect("scan");

        let sent = bodies.lock().expect("lock")[0].clone();
        assert!(sent.contains(r#""filename":"creds.env""#), "{sent}");
        assert!(
            !sent.contains("secrets\\\\") && !sent.contains("secrets/"),
            "{sent}"
        );
    }

    /// Backdate the entry the hook wrote: ageing it past its TTL is the one thing
    /// a test cannot wait out. Edited from the outside, so no production API
    /// exists purely for this.
    fn age_stored_entry(seconds: i64) {
        let dir = config::cache_dir().expect("cache dir");
        let path = std::fs::read_dir(&dir)
            .expect("read_dir")
            .flatten()
            .map(|e| e.path())
            .next()
            .expect("the fetch wrote an entry");
        let mut entry: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        let stored_at = entry["stored_at"].as_i64().expect("stored_at");
        entry["stored_at"] = (stored_at - seconds).into();
        std::fs::write(&path, entry.to_string()).expect("write");
    }

    /// GIVEN an instance whose limits this hook has never fetched
    /// WHEN they are resolved, and resolved again from a second process
    /// THEN the first run pays one `/v1/metadata` round trip and writes what it
    /// learned; the second answers from that file.
    #[test]
    fn a_cold_resolution_fetches_once_and_a_warm_one_not_at_all() {
        let (_guard, _dir) =
            crate::subcommands::secret::scan::ai_hook::verdict_cache::with_cache_dir();
        let (url, hits) = metadata_api();

        let cold = limits(&config_for(url.clone()));
        assert_eq!(cold.maximum_document_size, 4096);
        assert_eq!(cold.maximum_documents_per_scan, 5);
        assert_eq!(
            cold.maximum_payload_size,
            1_000_000 - SIZE_METADATA_OVERHEAD
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let warm = limits(&config_for(url));
        assert_eq!(warm.maximum_document_size, 4096);
        assert_eq!(warm.maximum_documents_per_scan, 5);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the warm run refetched");
    }

    /// GIVEN a limits entry this hook wrote longer ago than its TTL
    /// WHEN the limits are resolved
    /// THEN the instance is asked again and the answer replaces the stale entry.
    #[test]
    fn an_expired_entry_is_refetched_and_rewritten() {
        let (_guard, _dir) =
            crate::subcommands::secret::scan::ai_hook::verdict_cache::with_cache_dir();
        let (url, hits) = metadata_api();

        limits(&config_for(url.clone()));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        age_stored_entry(301);

        let refetched = limits(&config_for(url.clone()));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(refetched.maximum_documents_per_scan, 5);
        limits(&config_for(url));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// GIVEN an instance that cannot be reached
    /// WHEN the limits are resolved
    /// THEN the compiled-in defaults answer, and no entry is cached: a failed
    /// fetch must not pin a guess for the next five minutes.
    #[test]
    fn an_unreachable_instance_falls_back_to_the_defaults_without_caching_them() {
        let (_guard, _dir) =
            crate::subcommands::secret::scan::ai_hook::verdict_cache::with_cache_dir();
        // Port 1 is unbound: connection refused, immediately.
        let url = "http://127.0.0.1:1".to_string();

        let resolved = limits(&config_for(url.clone()));
        assert_eq!(
            resolved.maximum_documents_per_scan,
            config::DEFAULT_MAX_DOCUMENTS_PER_SCAN
        );
        assert!(config::cached_instance_limits(&url, "token").is_none());
    }

    /// GIVEN an instance that answers the metadata request with a 503 and a JSON body
    /// WHEN the limits are resolved
    /// THEN the compiled-in defaults answer, and no entry is cached.
    #[test]
    fn an_error_response_falls_back_to_the_defaults_without_caching_them() {
        let (_guard, _dir) =
            crate::subcommands::secret::scan::ai_hook::verdict_cache::with_cache_dir();
        let (url, _bodies) = scan_api(vec![503]);

        let resolved = limits(&config_for(url.clone()));
        assert_eq!(
            resolved.maximum_documents_per_scan,
            config::DEFAULT_MAX_DOCUMENTS_PER_SCAN
        );
        assert!(config::cached_instance_limits(&url, "token").is_none());
    }

    fn split(json: &str, secret_config: &SecretConfig) -> Vec<DocumentResult> {
        let results: Vec<ScanResult> = serde_json::from_str(json).expect("valid");
        results
            .into_iter()
            .map(|r| split_result(r, secret_config, None))
            .collect()
    }

    fn parse_with(json: &str, secret_config: &SecretConfig) -> Vec<Vec<Secret>> {
        split(json, secret_config)
            .into_iter()
            .map(|r| r.secrets)
            .collect()
    }

    fn parse(json: &str) -> Vec<Vec<Secret>> {
        parse_with(json, &SecretConfig::default())
    }

    const AWS: &str = r#"[{"policy_breaks": [
        {"policy": "Secrets detection", "type": "AWS Keys", "known_secret": true,
         "matches": [{"match": "AKIAsomething", "type": "client_id"},
                     {"match": "s3cr3t", "type": "client_secret"}]}]}]"#;

    /// GIVEN match positions, one valid and one the message cannot use
    /// WHEN the scan result is parsed
    /// THEN the valid one is kept, the other reads as absent and the break stays.
    #[test]
    fn an_unusable_match_position_reads_as_absent() {
        let secrets = parse(
            r#"[{"policy_breaks": [{"policy": "Secrets detection", "type": "AWS Keys",
             "matches": [{"match": "AKIAsomething", "type": "client_id",
                          "index_start": 3, "index_end": -1}]}]}]"#,
        );
        let m = &secrets[0][0].matches[0];
        assert_eq!((m.index_start, m.index_end), (Some(3), None));
    }

    /// GIVEN a policy break with two matches
    /// WHEN `ignored_matches` holds either one match value or the break's ignore sha
    /// THEN the break is dropped.
    #[test]
    fn ignored_matches_accepts_a_literal_value_or_the_ignore_sha() {
        let by_value = SecretConfig {
            ignored_matches: vec!["AKIAsomething".into()],
            ..SecretConfig::default()
        };
        assert!(parse_with(AWS, &by_value)[0].is_empty());

        let sha = ignore_sha(&[
            Match {
                value: "AKIAsomething".into(),
                match_type: "client_id".into(),
                ..Default::default()
            },
            Match {
                value: "s3cr3t".into(),
                match_type: "client_secret".into(),
                ..Default::default()
            },
        ]);
        let by_sha = SecretConfig {
            ignored_matches: vec![sha],
            ..SecretConfig::default()
        };
        assert!(parse_with(AWS, &by_sha)[0].is_empty());
    }

    /// GIVEN the same matches in two orders
    /// WHEN their ignore sha is computed
    /// THEN it is the same sha, so a user's pasted value keeps working.
    #[test]
    fn ignore_sha_is_order_independent() {
        let a = ignore_sha(&[
            Match {
                value: "b".into(),
                match_type: "client_secret".into(),
                ..Default::default()
            },
            Match {
                value: "a".into(),
                match_type: "client_id".into(),
                ..Default::default()
            },
        ]);
        let b = ignore_sha(&[
            Match {
                value: "a".into(),
                match_type: "client_id".into(),
                ..Default::default()
            },
            Match {
                value: "b".into(),
                match_type: "client_secret".into(),
                ..Default::default()
            },
        ]);
        assert_eq!(a, b);
    }

    /// GIVEN a config ignoring the detector, or ignoring known secrets
    /// WHEN a known secret from that detector is reported
    /// THEN it is dropped either way.
    #[test]
    fn ignored_detectors_and_known_secrets_are_honoured() {
        let by_detector = SecretConfig {
            ignored_detectors: ["AWS Keys".to_string()].into_iter().collect(),
            ..SecretConfig::default()
        };
        assert!(parse_with(AWS, &by_detector)[0].is_empty());

        let known = SecretConfig {
            ignore_known_secrets: true,
            ..SecretConfig::default()
        };
        assert!(parse_with(AWS, &known)[0].is_empty());
    }

    /// GIVEN `all_secrets` together with an ignore rule that matches
    /// WHEN the break is filtered
    /// THEN it is kept, and therefore still blocks.
    #[test]
    fn all_secrets_keeps_ignored_secrets_so_they_still_block() {
        let config = SecretConfig {
            ignored_matches: vec!["AKIAsomething".into()],
            all_secrets: true,
            ..SecretConfig::default()
        };
        assert_eq!(parse_with(AWS, &config)[0].len(), 1);
    }

    /// GIVEN `all_secrets` and a break the dashboard excluded, with or without a code
    /// WHEN it is filtered
    /// THEN only the code of a detector turned off for AI hooks drops it.
    #[yare::parameterized(
        detector_off = { r#""exclude_code": "ai_hook_detector_disabled","#, 0 },
        unknown_code = { r#""exclude_code": "something_new","#, 1 },
        null_code = { r#""exclude_code": null,"#, 1 },
        no_code = { "", 1 },
    )]
    fn all_secrets_does_not_restore_a_detector_turned_off_for_ai_hooks(
        exclude_code: &str,
        kept: usize,
    ) {
        let config = SecretConfig {
            all_secrets: true,
            ..SecretConfig::default()
        };
        let json = format!(
            r#"[{{"policy_breaks": [{{"policy": "Secrets detection", "type": "AWS Keys",
                "is_excluded": true, {exclude_code}
                "matches": [{{"match": "AKIAsomething", "type": "apikey"}}]}}]}}]"#
        );
        let result = &split(&json, &config)[0];
        assert_eq!(
            (result.secrets.len(), result.filtered_out),
            (kept, 1 - kept)
        );
    }

    /// GIVEN one document with a secret of a detector turned off for AI hooks and
    /// one of an active detector
    /// WHEN it is split into secrets, with and without `all_secrets`
    /// THEN the active one still blocks, alone.
    #[test]
    fn an_active_secret_blocks_next_to_one_of_a_detector_turned_off() {
        let json = r#"[{"policy_breaks": [
            {"policy": "Secrets detection", "type": "AWS Keys", "is_excluded": true,
             "exclude_code": "ai_hook_detector_disabled",
             "matches": [{"match": "AKIAsomething", "type": "apikey"}]},
            {"policy": "Secrets detection", "type": "Linear API Key",
             "matches": [{"match": "lin_api_active", "type": "apikey"}]}]}]"#;
        for all_secrets in [false, true] {
            let config = SecretConfig {
                all_secrets,
                ..SecretConfig::default()
            };
            let result = &split(json, &config)[0];
            let values: Vec<&str> = result
                .secrets
                .iter()
                .map(|s| s.matches[0].value.as_str())
                .collect();
            assert_eq!(values, ["lin_api_active"], "all_secrets={all_secrets}");
            assert_eq!(result.filtered_out, 1);
        }
    }

    /// GIVEN a secrets-detection policy break
    /// WHEN the response is parsed
    /// THEN the detector name and the match reach the verdict.
    #[test]
    fn keeps_secret_policy_breaks() {
        let secrets = parse(
            r#"[{"policy_break_count": 1, "policies": [], "policy_breaks": [
                {"policy": "Secrets detection", "type": "AWS Keys",
                 "validity": "valid", "known_secret": false,
                 "matches": [{"match": "AKIAsomething", "type": "apikey"}]}]}]"#,
        );
        assert_eq!(secrets[0].len(), 1);
        assert_eq!(secrets[0][0].detector_display_name, "AWS Keys");
        assert_eq!(secrets[0][0].matches[0].value, "AKIAsomething");
    }

    /// GIVEN breaks that are excluded, not about secrets, or about a deletion
    /// WHEN the response is parsed
    /// THEN none of them blocks.
    #[test]
    fn drops_excluded_non_secret_and_deleted_breaks() {
        let secrets = parse(
            r#"[{"policy_breaks": [
                {"policy": "Secrets detection", "type": "A", "is_excluded": true, "matches": []},
                {"policy": "File extensions", "type": "B", "matches": []},
                {"policy": "Secrets detection", "type": "C", "diff_kind": "deletion", "matches": []}]}]"#,
        );
        assert!(secrets[0].is_empty());
    }

    /// GIVEN a response with no policy breaks
    /// WHEN it is parsed
    /// THEN no secrets are reported.
    #[test]
    fn empty_scan_result_yields_no_secrets() {
        assert_eq!(parse(r#"[{"policy_breaks": []}]"#)[0].len(), 0);
    }

    /// GIVEN a clean response, a locally-ignored break and a blocking break
    /// WHEN each is split into secrets and filtered-out counts
    /// THEN only the clean one has both empty, which is what makes it cacheable.
    #[test]
    fn locally_filtered_breaks_are_counted_separately() {
        let clean = &split(r#"[{"policy_breaks": []}]"#, &SecretConfig::default())[0];
        assert!(clean.secrets.is_empty() && clean.filtered_out == 0);

        let ignored = SecretConfig {
            ignored_matches: vec!["AKIAsomething".into()],
            ..SecretConfig::default()
        };
        let filtered = &split(AWS, &ignored)[0];
        assert!(filtered.secrets.is_empty() && filtered.filtered_out == 1);

        let blocked = &split(AWS, &SecretConfig::default())[0];
        assert_eq!((blocked.secrets.len(), blocked.filtered_out), (1, 0));
    }

    /// GIVEN one document where the API reports the same secret twice, plus a
    /// different one
    /// WHEN it is split into secrets
    /// THEN the repeat is reported once and is not counted as filtered out.
    #[test]
    fn a_secret_reported_twice_in_one_document_counts_once() {
        let json = r#"[{"policy_breaks": [
            {"policy": "Secrets detection", "type": "Linear API Key",
             "matches": [{"match": "lin_api_same", "type": "apikey"}]},
            {"policy": "Secrets detection", "type": "Linear API Key",
             "matches": [{"match": "lin_api_same", "type": "apikey"}]},
            {"policy": "Secrets detection", "type": "Linear API Key",
             "matches": [{"match": "lin_api_other", "type": "apikey"}]}]}]"#;
        let result = &split(json, &SecretConfig::default())[0];
        let values: Vec<&str> = result
            .secrets
            .iter()
            .map(|s| s.matches[0].value.as_str())
            .collect();
        assert_eq!(values, ["lin_api_same", "lin_api_other"]);
        assert_eq!(result.filtered_out, 0);
    }
}

/// GIVEN a validity id the API reported
/// WHEN it is turned into the label the message shows
/// THEN known ids get their wording and an unknown one keeps its own text.
#[test]
fn validity_labels_cover_the_known_ids_and_keep_unknown_ones() {
    let label = |raw: &str| {
        serde_json::from_value::<Validity>(Value::String(raw.into()))
            .expect("any string is a validity")
            .label()
    };
    assert_eq!(label("valid"), "it works");
    assert_eq!(label("invalid"), "it does not work");
    assert_eq!(
        label("no_checker"),
        "GitGuardian cannot check whether it works"
    );
    assert_eq!(
        label("cannot_check"),
        "GitGuardian cannot check whether it works"
    );
    assert_eq!(
        label("failed_to_check"),
        "GitGuardian failed to check whether it works"
    );
    assert_eq!(label("Something-New"), "something-new");
}
