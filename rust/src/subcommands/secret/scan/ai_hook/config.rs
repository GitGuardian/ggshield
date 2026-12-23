//! API token and instance URL resolution.
//!
//! The token is `GITGUARDIAN_API_KEY`, or else the token that `gg_credential_store`
//! returns for the instance. The `.gitguardian.yaml` half of `Config` lives in
//! `user_config.rs`.

use std::env::var;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use chrono::Utc;
use clap::ArgMatches;
use gg_credential_store::{
    Cause as StoreCause, Credential, CredentialStore, CredentialStoreError as StoreError, Location,
    ReadRequest, SkipReason, Source,
};
use gg_url::{ApiUrl, DashboardUrl};
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use serde::{Deserialize, Serialize};

use crate::cache::CacheKey;
use crate::config::ConfigParameterValue::DotEnv;
use crate::config::{Setting, Sources};
use crate::error::{Cause, Error};
use crate::subcommands::secret::scan::ai_hook::api::timeout_secs;
use crate::subcommands::secret::scan::ai_hook::secure_file;
use crate::subcommands::secret::scan::ai_hook::shadow;
use crate::subcommands::secret::scan::ai_hook::user_config::{self, UserConfig};
use crate::tls::{self, TlsError};

const ALLOW_KEYCHAIN_DIALOG_ENV_VAR: &str = "GGSHIELD_ALLOW_KEYCHAIN_DIALOG";
const NO_KEYRING_ENV_VAR: &str = "GGSHIELD_NO_KEYRING";

#[cfg(target_os = "macos")]
const CREDENTIAL_STORE: &str = "macOS Keychain";
#[cfg(windows)]
const CREDENTIAL_STORE: &str = "Windows Credential Manager";
#[cfg(target_os = "linux")]
const CREDENTIAL_STORE: &str = "Secret Service";
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
const CREDENTIAL_STORE: &str = "OS credential store";

#[derive(Debug, Clone, thiserror::Error)]
pub enum CredentialStoreError {
    #[error("ggshield could not read its token from the {}", CREDENTIAL_STORE)]
    Denied,
    #[error(
        "ggshield's token should be in the {}, but it is not there",
        CREDENTIAL_STORE
    )]
    Missing,
    #[error("ggshield could not read its token: {0}")]
    Unusable(String),
    #[error("ggshield could not load its configuration: {0}")]
    ConfigFile(String),
}

/// Why the token could not be read. The config keeps it, so that each use of the
/// token fails the same way.
#[derive(Debug, Clone)]
enum TokenReadError {
    /// No usable token is stored. Holds why the machine token was not used, if the
    /// machine has one.
    NoToken(Option<SkipReason>),
    CredentialStore(CredentialStoreError),
}

impl From<StoreError> for TokenReadError {
    fn from(error: StoreError) -> Self {
        match error.cause() {
            StoreCause::NoToken | StoreCause::Expired(_) => TokenReadError::NoToken(None),
            StoreCause::MachineTokenSkipped(reason) => {
                TokenReadError::NoToken(Some(reason.clone()))
            }
            StoreCause::OsStoreItemMissing => {
                TokenReadError::CredentialStore(CredentialStoreError::Missing)
            }
            StoreCause::OsStoreUnavailable(_) if getenv_bool(NO_KEYRING_ENV_VAR) => {
                TokenReadError::NoToken(None)
            }
            StoreCause::OsStoreDenied
            | StoreCause::OsStoreLocked(_)
            | StoreCause::OsStoreUnavailable(_) => {
                TokenReadError::CredentialStore(CredentialStoreError::Denied)
            }
            StoreCause::Read(_) | StoreCause::Malformed(_) => {
                TokenReadError::CredentialStore(CredentialStoreError::ConfigFile(error.to_string()))
            }
            _ => TokenReadError::CredentialStore(CredentialStoreError::Unusable(error.to_string())),
        }
    }
}

impl From<TokenReadError> for Error {
    fn from(error: TokenReadError) -> Self {
        match error {
            TokenReadError::NoToken(None) => Cause::Unauthorized.into(),
            TokenReadError::NoToken(Some(reason)) => Error::from(Cause::Unauthorized)
                .context(format!("The machine token was not used: {reason}.")),
            TokenReadError::CredentialStore(error) => error.into(),
        }
    }
}

/// pygitguardian's `DOCUMENT_SIZE_THRESHOLD_BYTES`: the default per-document
/// ceiling, and the size past which the ai-hook stops caching a verdict.
pub const MAXIMUM_DOCUMENT_SIZE: usize = 1_048_576;
/// pygitguardian's `MULTI_DOCUMENT_LIMIT`. One document past the instance's own
/// value the API answers 400, which in this hook means failing open.
pub const DEFAULT_MAX_DOCUMENTS_PER_SCAN: usize = 20;
/// `_SIZE_METADATA_OVERHEAD` (secret_scanner.py): request framing that any
/// advertised payload ceiling has to leave room for.
pub const SIZE_METADATA_OVERHEAD: usize = 10_240;
/// pygitguardian's `MAXIMUM_PAYLOAD_SIZE` minus the framing overhead: the bytes
/// one scan may carry, all its documents together.
pub const MAXIMUM_PAYLOAD_SIZE: usize = 2_621_440 - SIZE_METADATA_OVERHEAD;

/// This instance's scan limits. `Default` is the compiled-in set.
///
/// `maximum_payload_size` is the *net* document budget, i.e. already reduced by
/// `SIZE_METADATA_OVERHEAD`, not the ceiling the API advertises.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Limits {
    pub maximum_document_size: usize,
    pub maximum_documents_per_scan: usize,
    pub maximum_payload_size: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            maximum_document_size: MAXIMUM_DOCUMENT_SIZE,
            maximum_documents_per_scan: DEFAULT_MAX_DOCUMENTS_PER_SCAN,
            maximum_payload_size: MAXIMUM_PAYLOAD_SIZE,
        }
    }
}

/// The scan limits ggshield's auth-check cache holds for one (instance, token)
/// pair. `None` fields were absent from the cache entry.
#[derive(Debug, Default, Clone, Copy)]
pub struct CachedLimits {
    pub maximum_document_size: Option<usize>,
    pub maximum_documents_per_scan: Option<usize>,
    /// The advertised whole-request ceiling, before `SIZE_METADATA_OVERHEAD`.
    pub maximum_payload_size: Option<usize>,
}

/// `auth_check.yaml` as `ggshield/core/auth_check_cache.py` writes it, reduced to
/// the scan limits.
#[derive(Debug, Default, Deserialize)]
struct AuthCheckCache {
    #[serde(default)]
    key_hash: String,
    #[serde(default)]
    expires_at: i64,
    #[serde(default)]
    maximum_payload_size: Option<usize>,
    #[serde(default)]
    secret_scan_preferences: Option<CachedScanPreferences>,
}

#[derive(Debug, Default, Deserialize)]
struct CachedScanPreferences {
    #[serde(default)]
    maximum_document_size: Option<usize>,
    #[serde(default)]
    maximum_documents_per_scan: Option<usize>,
}

/// The limits ggshield recorded the last time it verified this token, from
/// `check_client_api_key()`'s `/v1/metadata` fetch, so whichever implementation
/// ran last answers for the other. Read-only to us, and every failure is a miss.
pub fn cached_limits(api_url: &str, token: &str) -> Option<CachedLimits> {
    let raw = std::fs::read_to_string(cache_dir()?.join("auth_check.yaml")).ok()?;
    let cache: AuthCheckCache = serde_yaml_ng::from_str(&raw).ok()?;
    if cache.key_hash != CacheKey::new(&[api_url, token]).as_str() || cache.expires_at < now_unix()
    {
        return None;
    }
    let preferences = cache.secret_scan_preferences.unwrap_or_default();
    Some(CachedLimits {
        maximum_document_size: preferences.maximum_document_size,
        maximum_documents_per_scan: preferences.maximum_documents_per_scan,
        maximum_payload_size: cache.maximum_payload_size,
    })
}

/// The hook's *own* limits cache, next to the verdict cache. `auth_check.yaml`
/// above is read-only to us because it also short-circuits Python's token-scopes
/// check and carries `remediation_messages` and `secrets_engine_version`; this one
/// is ours to write, so it stays warm when only the native binary runs.
const LIMITS_FILENAME: &str = "ai_hook_limits.json";

/// `auth_check.yaml`'s own expiry, so an instance that lowers a limit sees it
/// applied within five minutes whichever hook is installed.
const LIMITS_TTL_SECONDS: i64 = 300;

/// One (instance, token) pair's limits, as stored. `stored_at` rather than an
/// absolute expiry, so a future timestamp reads as *not fresh*.
#[derive(Debug, Serialize, Deserialize)]
struct LimitsCacheEntry {
    key: String,
    stored_at: i64,
    limits: Limits,
}

/// The limits this hook last fetched for (`api_url`, `token`), or `None` when
/// there is no entry we can trust. Every failure is a miss, which costs one
/// `/v1/metadata` fetch and never a wrong limit.
pub fn cached_instance_limits(api_url: &str, token: &str) -> Option<Limits> {
    let raw = secure_file::read_if_trusted(&cache_dir()?.join(LIMITS_FILENAME))?;
    let entry: LimitsCacheEntry = serde_json::from_str(&raw).ok()?;
    let age = now_unix().checked_sub(entry.stored_at)?;
    let key = CacheKey::new(&[api_url, token]);
    if entry.key != key.as_str() || !(0..LIMITS_TTL_SECONDS).contains(&age) {
        return None;
    }
    // A zero is not a limit: `max_documents_per_scan` drives the chunking loop.
    let limits = entry.limits;
    [
        limits.maximum_document_size,
        limits.maximum_documents_per_scan,
        limits.maximum_payload_size,
    ]
    .iter()
    .all(|value| *value > 0)
    .then_some(limits)
}

/// Remember the limits fetched for (`api_url`, `token`). Best effort: a lost
/// write costs the next invocation a round trip, nothing more.
pub fn store_instance_limits(api_url: &str, token: &str, limits: Limits) {
    let Some(dir) = cache_dir() else {
        return;
    };
    if secure_file::create_dir_private(&dir).is_err() {
        return;
    }
    let Ok(json) = serde_json::to_string(&LimitsCacheEntry {
        key: CacheKey::new(&[api_url, token]).as_str().to_owned(),
        stored_at: now_unix(),
        limits,
    }) else {
        return;
    };
    // Write beside the target and rename: the hook fires twice per tool call and
    // the two runs overlap, and rename within one directory is atomic. The pid
    // keeps two overlapping writers off each other's temp file.
    let temp = dir.join(format!("{LIMITS_FILENAME}.{}.tmp", std::process::id()));
    if secure_file::write_private(&temp, &json).is_err()
        || std::fs::rename(&temp, dir.join(LIMITS_FILENAME)).is_err()
    {
        let _ = std::fs::remove_file(&temp);
    }
}

#[derive(Debug)]
pub struct Config {
    pub api_url: String,
    instance: DashboardUrl,
    /// Whether a `.env` set `GITGUARDIAN_API_KEY`.
    api_key_from_dotenv: bool,
    /// The store of the token, unless `GITGUARDIAN_API_KEY` gives the token.
    credential_store: Option<CredentialStore>,
    /// The token and where it comes from, read at most once: see [`Config::token`].
    credential: OnceLock<Result<Credential, TokenReadError>>,
    pub user: UserConfig,
    pub ca_bundle: Option<String>,
    pub api_timeout: Option<String>,
    /// The detector group that `shadow` counts for, if any.
    pub shadow_detector: Option<String>,
    /// Instance limits, resolved at most once per run. The hook's `api` module
    /// owns the resolution order; this is where the answer is memoised.
    pub limits: OnceLock<Limits>,
    pub agent: OnceLock<Result<ureq::Agent, TlsError>>,
}

impl Config {
    /// The API token, read at most once and kept for the rest of the process,
    /// failure included.
    pub fn token(&self) -> Result<&str, Error> {
        Ok(&self.credential()?.token)
    }

    /// Whether a read of the token of the instance goes to the OS credential store.
    /// It can wait for a lock there and, on macOS, ask the keychain, so that read
    /// waits for the first use of the token. A user token that is expired, or that
    /// `GGSHIELD_NO_KEYRING` keeps out of the OS store, is not read there. Tokens
    /// that cannot be listed are read at once, and that read reports the failure.
    fn token_is_in_os_store(&self) -> bool {
        let Some(Ok(stored)) = self.credential_store.as_ref().map(CredentialStore::list) else {
            return false;
        };
        let user_store_is_off = getenv_bool(NO_KEYRING_ENV_VAR);
        let now = Utc::now();
        stored.tokens.iter().any(|token| {
            token.instance == self.instance
                && match token.location {
                    Location::MachineOsStore { .. } => true,
                    Location::UserOsStore => {
                        !user_store_is_off && token.info.expire_at.is_none_or(|date| date > now)
                    }
                    _ => false,
                }
        })
    }

    /// The ID of the machine that a machine token is bound to. The API requires it
    /// with each request of such a token.
    pub fn bound_machine_id(&self) -> Option<&str> {
        match &self.credential().ok()?.source {
            Source::MachineOsStore { machine_id } | Source::MachineFile { machine_id } => {
                Some(machine_id)
            }
            _ => None,
        }
    }

    /// Where the token comes from, for `machine doctor --probe`.
    pub fn token_source(&self) -> Result<&'static str, Error> {
        Ok(match &self.credential()?.source {
            Source::Explicit if self.api_key_from_dotenv => ".env file",
            Source::Explicit => "environment variable",
            Source::MachineOsStore { .. } | Source::MachineFile { .. } => "machine token",
            Source::UserOsStore { .. } => "keyring",
            Source::UserFile { .. } => "user config",
        })
    }

    /// The token of the instance from the credential store, with its origin. The
    /// machine token is used if it grants the `scan` scope, else the user token.
    fn credential(&self) -> Result<&Credential, Error> {
        self.credential
            .get_or_init(|| {
                let store = self
                    .credential_store
                    .as_ref()
                    .ok_or(TokenReadError::NoToken(None))?;
                let request = ReadRequest::default()
                    .with_required_scopes([ApiTokenScope::Scan.to_string()])
                    .with_interactive(getenv_bool(ALLOW_KEYCHAIN_DIALOG_ENV_VAR));
                Ok(store.read(&self.instance, &request)?)
            })
            .as_ref()
            .map_err(|error| error.clone().into())
    }

    /// The agent for the API, built on first use and kept for the rest of the
    /// process, failure included.
    pub fn agent(&self) -> Result<ureq::Agent, TlsError> {
        self.agent
            .get_or_init(|| {
                tls::agent(
                    self.user.insecure,
                    self.ca_bundle.as_deref().map(Path::new),
                    Duration::from_secs(timeout_secs(self)),
                )
            })
            .clone()
    }

    /// A config with a token already in hand.
    #[cfg(test)]
    pub fn with_token(api_url: String, token: String, user: UserConfig) -> Self {
        let source = Source::Explicit;
        Config {
            api_url,
            instance: DashboardUrl::default(),
            api_key_from_dotenv: false,
            credential_store: None,
            credential: OnceLock::from(Ok(Credential { token, source })),
            user,
            ca_bundle: None,
            api_timeout: None,
            shadow_detector: None,
            limits: OnceLock::new(),
            agent: OnceLock::new(),
        }
    }

    /// A config with the machine token of the machine `machine_id`.
    #[cfg(test)]
    pub fn with_machine_token(api_url: String, machine_id: &str) -> Self {
        let source = Source::MachineFile {
            machine_id: machine_id.to_owned(),
        };
        let token = "gg_mat_token".to_owned();
        Config {
            credential: OnceLock::from(Ok(Credential { token, source })),
            ..Config::with_token(api_url, String::new(), UserConfig::default())
        }
    }
}

/// `get_cache_dir()`, i.e. platformdirs' `user_cache_dir("ggshield",
/// "GitGuardian")`, whose Windows arm adds a `Cache` component.
pub fn cache_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("GG_CACHE_DIR") {
        return Some(PathBuf::from(dir));
    }
    #[cfg(windows)]
    let base = dirs::data_local_dir().map(|d| d.join("GitGuardian").join("ggshield").join("Cache"));
    #[cfg(not(windows))]
    let base = dirs::cache_dir().map(|d| d.join("ggshield"));
    base
}

/// One variable, `.env` first: `ggshield` loads the file with
/// `load_dotenv(dot_env_path, override=True)` (`core/env_utils.py`), so a value in
/// the file replaces the process environment.
fn variable(sources: &Sources, name: &'static str) -> Option<String> {
    let parameter = sources
        .setting::<String, _>(Setting::new().variable(name))
        .ok()?;
    let values = parameter.values();
    values
        .iter()
        .find(|value| matches!(value, DotEnv(_)))
        .or(values.first())
        .map(|value| value.get().clone())
}

/// Whether `.env` sets `name`, which [`variable`] then prefers.
fn from_dotenv(sources: &Sources, name: &'static str) -> bool {
    sources
        .setting::<String, _>(Setting::new().variable(name))
        .is_ok_and(|parameter| {
            parameter
                .values()
                .iter()
                .any(|value| matches!(value, DotEnv(_)))
        })
}

fn dashboard_url(url: &str) -> Result<DashboardUrl, Error> {
    match url.parse() {
        Ok(dashboard_url) => Ok(dashboard_url),
        Err(_) => Err(Cause::InvalidUrlScheme {
            kind: "dashboard",
            url: url.to_string(),
        }
        .into()),
    }
}

/// The instance the scan should talk to, as a *dashboard* URL.
/// `Config.get_instance_name_and_source()`, in its priority order, minus the
/// `--instance` flag (the hook is always invoked without arguments). The
/// instance that the machine is enrolled with, `enrolled`, replaces the built-in
/// default.
fn instance_name(
    user: &UserConfig,
    sources: &Sources,
    enrolled: Option<DashboardUrl>,
) -> Result<DashboardUrl, Error> {
    if let Some(url) = variable(sources, "GITGUARDIAN_INSTANCE") {
        return dashboard_url(&url);
    }
    if let Some(url) = variable(sources, "GITGUARDIAN_API_URL") {
        return match url.parse::<ApiUrl>() {
            Ok(api_url) => Ok(DashboardUrl::from(api_url)),
            Err(_) => Err(Cause::InvalidUrlScheme { kind: "API", url }.into()),
        };
    }
    if let Some(url) = &user.instance {
        return dashboard_url(url);
    }
    Ok(enrolled.unwrap_or_default())
}

/// One variable, `.env` first like everywhere else here. Sources that cannot be
/// read are skipped: this is only consulted once a scan already failed.
pub fn env_override(key: &'static str) -> Option<String> {
    match Sources::load(ArgMatches::default()) {
        Ok(sources) => variable(&sources, key),
        Err(_) => var(key).ok(),
    }
}

pub fn resolve() -> Result<Config, Error> {
    let user = user_config::load()?;
    let sources = Sources::load(ArgMatches::default())?;
    // Printed now: an error that follows, such as a missing token, may come from
    // what the warning reports.
    for warning in sources.warnings() {
        eprintln!("Warning: {warning}");
    }

    let store = CredentialStore::new();
    let enrolled = store
        .as_ref()
        .ok()
        .and_then(|store| store.managed_instance().ok().flatten());
    let instance = instance_name(&user, &sources, enrolled)?;
    let api_url = ApiUrl::from(instance.clone()).to_string();
    let ca_bundle = ca_bundle(&sources);
    let api_timeout = variable(&sources, "GITGUARDIAN_API_TIMEOUT");
    let shadow_detector =
        variable(&sources, shadow::DETECTOR_ENV_VAR).filter(|detector| !detector.is_empty());

    let api_key = variable(&sources, "GITGUARDIAN_API_KEY").filter(|token| !token.is_empty());
    let api_key_from_dotenv = api_key.is_some() && from_dotenv(&sources, "GITGUARDIAN_API_KEY");
    let (credential_store, credential) = match api_key {
        Some(token) => {
            let source = Source::Explicit;
            (None, OnceLock::from(Ok(Credential { token, source })))
        }
        None => {
            let store = store.map_err(TokenReadError::from)?;
            (Some(store), OnceLock::new())
        }
    };
    let config = Config {
        api_url,
        instance,
        api_key_from_dotenv,
        credential_store,
        credential,
        user,
        ca_bundle,
        api_timeout,
        shadow_detector,
        limits: OnceLock::new(),
        agent: OnceLock::new(),
    };
    if !config.token_is_in_os_store() {
        config.token()?;
    }
    Ok(config)
}

fn ca_bundle(sources: &Sources) -> Option<String> {
    pick_ca_bundle(
        variable(sources, "REQUESTS_CA_BUNDLE"),
        variable(sources, "CURL_CA_BUNDLE"),
    )
}

fn pick_ca_bundle(requests: Option<String>, curl: Option<String>) -> Option<String> {
    requests
        .filter(|path| !path.is_empty())
        .or(curl.filter(|path| !path.is_empty()))
}

/// `getenv_bool()` (utils/os.py): set to anything other than `false` or `0`,
/// case-insensitively, counts as true — including the empty string.
pub fn getenv_bool(key: &str) -> bool {
    std::env::var(key).is_ok_and(|v| !matches!(v.to_lowercase().as_str(), "false" | "0"))
}

fn now_unix() -> i64 {
    Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use gg_fs::{WriteOptions, write_with};

    use super::*;
    use crate::subcommands::secret::scan::ai_hook::hash::sha256_hex;
    use crate::utils::test_utils::exclusive;

    /// GIVEN a variable set both in the real environment and in a `.env`
    /// WHEN it is resolved
    /// THEN the `.env` wins, as `ggshield` loads the file with `override=True`.
    #[test]
    fn a_dotenv_value_overrides_the_real_environment() {
        let _guard = exclusive();
        let (_dir, original) = in_a_checkout(&[(".env", "GITGUARDIAN_API_KEY=from-the-dotenv\n")]);
        // SAFETY: serialised by `exclusive()`, removed below.
        unsafe {
            std::env::set_var("GITGUARDIAN_API_KEY", "from-the-environment");
            std::env::set_var("REQUESTS_CA_BUNDLE", "/from-the-environment.pem");
        }

        let sources = Sources::load(ArgMatches::default()).expect("sources");
        let api_key = variable(&sources, "GITGUARDIAN_API_KEY");
        // ...and a variable the file does not bind still comes from the process.
        let ca_bundle = variable(&sources, "REQUESTS_CA_BUNDLE");
        // `machine doctor --probe` reports where the token came from.
        let key_from_dotenv = from_dotenv(&sources, "GITGUARDIAN_API_KEY");
        let ca_from_dotenv = from_dotenv(&sources, "REQUESTS_CA_BUNDLE");

        unsafe {
            std::env::remove_var("GITGUARDIAN_API_KEY");
            std::env::remove_var("REQUESTS_CA_BUNDLE");
        }
        std::env::set_current_dir(original).expect("chdir back");
        assert_eq!(api_key.as_deref(), Some("from-the-dotenv"));
        assert_eq!(ca_bundle.as_deref(), Some("/from-the-environment.pem"));
        assert!(key_from_dotenv);
        assert!(!ca_from_dotenv);
    }

    /// GIVEN REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE values
    /// WHEN the CA bundle is picked
    /// THEN REQUESTS_CA_BUNDLE wins, then CURL_CA_BUNDLE, and empty values count as unset
    #[test]
    fn the_ca_bundle_is_picked_like_requests_does() {
        let requests = Some("/requests.pem".to_string());
        let curl = Some("/curl.pem".to_string());
        let empty = Some(String::new());

        assert_eq!(pick_ca_bundle(requests.clone(), curl.clone()), requests);
        assert_eq!(pick_ca_bundle(None, curl.clone()), curl);
        assert_eq!(pick_ca_bundle(empty.clone(), curl.clone()), curl);
        assert_eq!(pick_ca_bundle(empty, None), None);
        assert_eq!(pick_ca_bundle(None, None), None);
    }

    /// GIVEN REQUESTS_CA_BUNDLE bound in the `.env` the CLI would read
    /// WHEN the CA bundle is resolved
    /// THEN the `.env` value is used, as the CLI exports the whole file
    #[test]
    fn a_dotenv_ca_bundle_is_used() {
        let _guard = exclusive();
        let (_dir, original) = in_a_checkout(&[(".env", "REQUESTS_CA_BUNDLE=/corporate.pem\n")]);

        let resolved = Sources::load(ArgMatches::default()).map(|sources| ca_bundle(&sources));

        std::env::set_current_dir(original).expect("chdir back");
        assert_eq!(resolved.ok().flatten().as_deref(), Some("/corporate.pem"));
    }

    /// A temporary git checkout — `root/.git` plus a `root/sub` working directory
    /// — with `files` written relative to `root`. Returns the tempdir (kept alive
    /// by the caller) and the original cwd.
    fn in_a_checkout(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let original = std::env::current_dir().expect("cwd");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        std::fs::create_dir(dir.path().join("sub")).expect("mkdir sub");
        for (name, content) in files {
            std::fs::write(dir.path().join(name), content).expect("write");
        }
        std::env::set_current_dir(dir.path().join("sub")).expect("chdir");
        (dir, original)
    }

    /// The instance resolved with `vars` exported, or `Err`
    /// with the decline message.
    fn resolved_instance(vars: &[(&str, &str)]) -> Result<String, String> {
        // SAFETY: every caller holds `exclusive()`, and the vars are cleared
        // before returning.
        unsafe {
            for (key, value) in vars {
                std::env::set_var(key, value);
            }
        }
        let resolved = Sources::load(ArgMatches::default())
            .and_then(|sources| instance_name(&UserConfig::default(), &sources, None))
            .map(|instance| instance.to_string())
            .map_err(|error| crate::subcommands::secret::scan::ai_hook::error::warning(&error));
        unsafe {
            for (key, _) in vars {
                std::env::remove_var(key);
            }
        }
        resolved
    }

    /// GIVEN an instance or API URL over cleartext http, and loopback hosts
    /// WHEN the instance is resolved
    /// THEN the cleartext ones are refused with `validate_instance_url()`'s message
    /// — the token and the scanned content would otherwise go out unencrypted —
    /// and a local instance still works.
    #[test]
    fn a_cleartext_instance_is_refused() {
        let _guard = exclusive();
        let (_dir, original) = in_a_checkout(&[]);

        for (vars, expected) in [
            (
                [("GITGUARDIAN_INSTANCE", "http://gg.example.com")],
                Some("Invalid scheme for dashboard URL 'http://gg.example.com', expected HTTPS"),
            ),
            (
                [("GITGUARDIAN_API_URL", "http://gg.example.com/exposed")],
                Some("Invalid scheme for API URL 'http://gg.example.com/exposed', expected HTTPS"),
            ),
            ([("GITGUARDIAN_INSTANCE", "https://gg.example.com")], None),
            ([("GITGUARDIAN_INSTANCE", "http://localhost:8000")], None),
            ([("GITGUARDIAN_INSTANCE", "http://127.0.0.1:8000")], None),
            ([("GITGUARDIAN_API_URL", "http://localhost:8000")], None),
        ] {
            let resolved = resolved_instance(&vars);
            match expected {
                None => assert!(resolved.is_ok(), "{vars:?}: {resolved:?}"),
                Some(detail) => {
                    let Err(message) = &resolved else {
                        panic!("{vars:?} was accepted: {resolved:?}");
                    };
                    assert!(message.contains(detail), "{vars:?}: {message}");
                    assert!(message.contains("NOT scanned for secrets"), "{message}");
                }
            }
        }

        std::env::set_current_dir(original).expect("chdir back");
    }

    /// GIVEN a `.gitguardian.yaml` naming a cleartext instance
    /// WHEN the instance is resolved
    /// THEN it is refused.
    #[test]
    fn a_cleartext_instance_from_the_user_config_is_refused() {
        let _guard = exclusive();
        let (_dir, original) = in_a_checkout(&[]);
        let user = UserConfig {
            instance: Some("http://gg.example.com".to_string()),
            ..UserConfig::default()
        };
        let resolved = Sources::load(ArgMatches::default())
            .and_then(|sources| instance_name(&user, &sources, None));

        std::env::set_current_dir(original).expect("chdir back");
        assert!(resolved.is_err());
    }

    /// GIVEN a machine that is enrolled with an instance
    /// WHEN the instance is resolved
    /// THEN it replaces the built-in default, and the instance of the user config
    /// wins over it.
    #[test]
    fn the_enrolled_instance_replaces_the_default_only() {
        let _guard = exclusive();
        let (_dir, original) = in_a_checkout(&[]);
        let enrolled: DashboardUrl = "https://enrolled.example.com".parse().expect("instance");
        let configured = UserConfig {
            instance: Some("https://gg.example.com".to_string()),
            ..UserConfig::default()
        };
        let sources = Sources::load(ArgMatches::default()).expect("sources");

        let by_default = instance_name(&UserConfig::default(), &sources, Some(enrolled.clone()));
        let by_user_config = instance_name(&configured, &sources, Some(enrolled.clone()));

        std::env::set_current_dir(original).expect("chdir back");
        assert_eq!(by_default.expect("instance"), enrolled);
        assert_eq!(
            by_user_config.expect("instance").to_string(),
            "https://gg.example.com"
        );
    }

    /// GIVEN a `.env` in the cwd, at the repository root, or named by
    /// `GITGUARDIAN_DOTENV_PATH`
    /// WHEN the config is resolved
    /// THEN the one `ggshield` would read is used — explicit path, else cwd, else
    /// repository root — and `GITGUARDIAN_DONT_LOAD_ENV` skips the file.
    #[test]
    fn the_dotenv_is_found_where_the_cli_looks_for_it() {
        let _guard = exclusive();
        let (dir, original) = in_a_checkout(&[
            (".env", "GITGUARDIAN_INSTANCE=https://gitroot\n"),
            ("other.env", "GITGUARDIAN_INSTANCE=https://explicit\n"),
        ]);

        assert_eq!(resolved_instance(&[]), Ok("https://gitroot".to_string()));
        std::fs::write(
            dir.path().join("sub/.env"),
            "GITGUARDIAN_INSTANCE=https://cwd\n",
        )
        .expect("write");
        assert_eq!(resolved_instance(&[]), Ok("https://cwd".to_string()));
        assert_eq!(
            resolved_instance(&[(
                "GITGUARDIAN_DOTENV_PATH",
                dir.path().join("other.env").to_str().expect("utf-8"),
            )]),
            Ok("https://explicit".to_string())
        );
        assert_eq!(
            resolved_instance(&[
                ("GITGUARDIAN_DONT_LOAD_ENV", "1"),
                ("GITGUARDIAN_INSTANCE", "https://env"),
            ]),
            Ok("https://env".to_string())
        );
        // Falsy spellings leave loading enabled, so the file beats the exported
        // variable.
        assert_eq!(
            resolved_instance(&[
                ("GITGUARDIAN_DONT_LOAD_ENV", "0"),
                ("GITGUARDIAN_INSTANCE", "https://env"),
            ]),
            Ok("https://cwd".to_string())
        );

        std::env::set_current_dir(original).expect("chdir back");
    }

    /// GIVEN a `.env` whose rejected line binds some *other* project's variable
    /// WHEN the config is resolved
    /// THEN it does not decline, and the tracked bindings around it still apply.
    #[test]
    fn an_unparseable_untracked_binding_does_not_block() {
        let _guard = exclusive();
        let (dir, original) = in_a_checkout(&[]);

        for content in [
            "FOO=\"a\\tb\"\nGITGUARDIAN_INSTANCE=https://cwd\n",
            "FOO=bar baz\nGITGUARDIAN_INSTANCE=https://cwd\n",
            "GITGUARDIAN_INSTANCE=https://cwd\nFOO='unterminated\n",
        ] {
            std::fs::write(dir.path().join("sub/.env"), content).expect("write");
            assert_eq!(
                resolved_instance(&[("GITGUARDIAN_INSTANCE", "https://env")]),
                Ok("https://cwd".to_string()),
                "{content:?}"
            );
        }

        std::env::set_current_dir(original).expect("chdir back");
    }

    /// GIVEN ggshield's auth-check cache on disk
    /// WHEN the hook reads this instance's scan limits from it
    /// THEN a matching, unexpired entry answers, and anything else is a miss.
    #[test]
    fn the_auth_check_cache_answers_only_for_this_token_while_it_is_fresh() {
        let _guard = exclusive();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth_check.yaml");
        // SAFETY: serialised by `exclusive()`, removed below.
        unsafe { std::env::set_var("GG_CACHE_DIR", dir.path()) };

        let entry = |key_hash: &str, expires_at: i64| {
            format!(
                "key_hash: {key_hash}\nexpires_at: {expires_at}\nscopes: null\n\
                 secrets_engine_version: null\nmaximum_payload_size: 5242880\n\
                 secret_scan_preferences:\n  maximum_document_size: 524288\n  \
                 maximum_documents_per_scan: 4\n"
            )
        };
        let hash = sha256_hex("https://api.example.com\0token");
        std::fs::write(&path, entry(&hash, now_unix() + 300)).expect("write");
        let limits = cached_limits("https://api.example.com", "token").expect("hit");
        assert_eq!(limits.maximum_document_size, Some(524_288));
        assert_eq!(limits.maximum_documents_per_scan, Some(4));
        assert_eq!(limits.maximum_payload_size, Some(5_242_880));

        assert!(cached_limits("https://api.example.com", "other").is_none());
        std::fs::write(&path, entry(&hash, now_unix() - 1)).expect("write");
        assert!(cached_limits("https://api.example.com", "token").is_none());
        std::fs::write(&path, "not: [yaml\n").expect("write");
        assert!(cached_limits("https://api.example.com", "token").is_none());
        std::fs::remove_file(&path).expect("remove");
        assert!(cached_limits("https://api.example.com", "token").is_none());

        unsafe { std::env::remove_var("GG_CACHE_DIR") };
    }

    /// Point the cache dir at a throwaway directory for the duration of a test.
    fn with_cache_dir(dir: &tempfile::TempDir) {
        // SAFETY: every caller holds `exclusive()`.
        unsafe { std::env::set_var("GG_CACHE_DIR", dir.path()) };
    }

    fn entry_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join(LIMITS_FILENAME)
    }

    const SEEDED: Limits = Limits {
        maximum_document_size: 524_288,
        maximum_documents_per_scan: 7,
        maximum_payload_size: 1_000_000,
    };

    /// Write an entry with a chosen age, to age it past the TTL or forge it into
    /// the future.
    fn seed_entry(dir: &tempfile::TempDir, api_url: &str, token: &str, age_seconds: i64) {
        let entry = LimitsCacheEntry {
            key: CacheKey::new(&[api_url, token]).as_str().to_owned(),
            stored_at: now_unix() - age_seconds,
            limits: SEEDED,
        };
        std::fs::write(
            entry_path(dir),
            serde_json::to_string(&entry).expect("json"),
        )
        .expect("write");
    }

    /// GIVEN limits this hook fetched and stored
    /// WHEN they are read back
    /// THEN the same (instance, token) hits while fresh, and another token,
    /// another instance, an expired entry and a future-dated one are all misses.
    #[test]
    fn the_limits_cache_answers_only_for_this_instance_and_token_while_it_is_fresh() {
        let _guard = exclusive();
        let dir = tempfile::tempdir().expect("tempdir");
        with_cache_dir(&dir);

        store_instance_limits("https://api.example.com", "token", SEEDED);
        let hit = cached_instance_limits("https://api.example.com", "token").expect("hit");
        assert_eq!(hit.maximum_document_size, 524_288);
        assert_eq!(hit.maximum_documents_per_scan, 7);
        assert_eq!(hit.maximum_payload_size, 1_000_000);

        assert!(cached_instance_limits("https://api.example.com", "other").is_none());
        assert!(cached_instance_limits("https://api.other.com", "token").is_none());

        seed_entry(
            &dir,
            "https://api.example.com",
            "token",
            LIMITS_TTL_SECONDS - 1,
        );
        assert!(cached_instance_limits("https://api.example.com", "token").is_some());
        seed_entry(
            &dir,
            "https://api.example.com",
            "token",
            LIMITS_TTL_SECONDS + 1,
        );
        assert!(cached_instance_limits("https://api.example.com", "token").is_none());
        // Clock skew, or an entry forged never to expire.
        seed_entry(&dir, "https://api.example.com", "token", -60);
        assert!(cached_instance_limits("https://api.example.com", "token").is_none());

        unsafe { std::env::remove_var("GG_CACHE_DIR") };
    }

    /// GIVEN a limits cache file that is corrupt, truncated, foreign or carries a
    /// zero limit
    /// WHEN it is read
    /// THEN every case is a miss and none of them panics.
    #[test]
    fn a_corrupt_or_zeroed_limits_cache_is_a_miss() {
        let _guard = exclusive();
        let dir = tempfile::tempdir().expect("tempdir");
        with_cache_dir(&dir);

        let key = CacheKey::new(&["https://api.example.com", "token"])
            .as_str()
            .to_owned();
        let stored_at = now_unix();
        let truncated = {
            let mut raw = serde_json::to_string(&LimitsCacheEntry {
                key: key.clone(),
                stored_at,
                limits: SEEDED,
            })
            .expect("json");
            raw.truncate(raw.len() / 2);
            raw
        };
        for content in [
            String::new(),
            "not json".to_string(),
            "[1, 2, 3]".to_string(),
            "{}".to_string(),
            truncated,
            // Shaped like ours, with somebody else's idea of a limit.
            format!(r#"{{"key": "{key}", "stored_at": {stored_at}, "limits": "large"}}"#),
            // A zero is not a limit.
            format!(
                r#"{{"key": "{key}", "stored_at": {stored_at}, "limits": {{"maximum_document_size": 0, "maximum_documents_per_scan": 7, "maximum_payload_size": 1000}}}}"#
            ),
            format!(
                r#"{{"key": "{key}", "stored_at": {stored_at}, "limits": {{"maximum_document_size": 10, "maximum_documents_per_scan": 0, "maximum_payload_size": 1000}}}}"#
            ),
        ] {
            std::fs::write(entry_path(&dir), &content).expect("write");
            assert!(
                cached_instance_limits("https://api.example.com", "token").is_none(),
                "{content:?} must not be trusted"
            );
        }
        std::fs::remove_file(entry_path(&dir)).expect("remove");
        assert!(cached_instance_limits("https://api.example.com", "token").is_none());

        unsafe { std::env::remove_var("GG_CACHE_DIR") };
    }

    /// GIVEN a limits cache file another local user could have written, or a
    /// symlink standing in for one
    /// WHEN it is read
    /// THEN it is refused, and the next write repairs its permissions to 0600.
    #[cfg(unix)]
    #[test]
    fn a_group_or_other_writable_or_symlinked_limits_cache_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = exclusive();
        let dir = tempfile::tempdir().expect("tempdir");
        with_cache_dir(&dir);

        store_instance_limits("https://api.example.com", "token", SEEDED);
        let mode = std::fs::metadata(entry_path(&dir))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "a fetched entry must not be readable");

        for mode in [0o660, 0o606, 0o666] {
            std::fs::set_permissions(entry_path(&dir), std::fs::Permissions::from_mode(mode))
                .expect("chmod");
            assert!(
                cached_instance_limits("https://api.example.com", "token").is_none(),
                "{mode:o} must not be trusted"
            );
        }
        store_instance_limits("https://api.example.com", "token", SEEDED);
        assert!(cached_instance_limits("https://api.example.com", "token").is_some());

        let elsewhere = dir.path().join("elsewhere.json");
        std::fs::rename(entry_path(&dir), &elsewhere).expect("rename");
        std::os::unix::fs::symlink(&elsewhere, entry_path(&dir)).expect("symlink");
        assert!(cached_instance_limits("https://api.example.com", "token").is_none());

        // The write replaces the symlink rather than writing through it.
        store_instance_limits("https://api.example.com", "token", SEEDED);
        assert!(cached_instance_limits("https://api.example.com", "token").is_some());
        assert!(
            !std::fs::symlink_metadata(entry_path(&dir))
                .expect("stat")
                .file_type()
                .is_symlink()
        );

        unsafe { std::env::remove_var("GG_CACHE_DIR") };
    }

    /// GIVEN a stored limits entry
    /// WHEN the write finishes
    /// THEN the cache directory holds only the entry: the temp file it was staged
    /// in was renamed over the target, so a concurrent run cannot read half of it.
    #[test]
    fn the_limits_cache_write_leaves_no_temp_file_behind() {
        let _guard = exclusive();
        let dir = tempfile::tempdir().expect("tempdir");
        with_cache_dir(&dir);

        store_instance_limits("https://api.example.com", "token", SEEDED);
        store_instance_limits("https://api.example.com", "token", SEEDED);
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [LIMITS_FILENAME]);

        unsafe { std::env::remove_var("GG_CACHE_DIR") };
    }

    fn example_instance() -> DashboardUrl {
        "https://example.invalid".parse().expect("valid URL")
    }

    /// Returns a config for `example_instance()` whose credential store reads a new
    /// config directory, where `auth_config.yaml` has one account with the fields
    /// `token`.
    fn config_with_account(token: &str) -> (tempfile::TempDir, Config) {
        let auth_config = format!(
            "instances:\n- url: https://example.invalid\n  accounts:\n  - {token}\n    \
             token_name: test\n    type: PAT\n    workspace_id: 1\n"
        );
        config_with_auth_config(&auth_config, false)
    }

    fn config_with_auth_config(auth_config: &str, no_keyring: bool) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("auth_config.yaml");
        write_with(&path, auth_config, &WriteOptions::private()).expect("write");
        // SAFETY: callers hold `exclusive()`, so no other test reads the env.
        unsafe {
            std::env::set_var("GG_CONFIG_DIR", dir.path());
            std::env::set_var("GG_CACHE_DIR", dir.path());
            match no_keyring {
                true => std::env::set_var(NO_KEYRING_ENV_VAR, "1"),
                false => std::env::remove_var(NO_KEYRING_ENV_VAR),
            }
        }
        let store = CredentialStore::new().expect("store");
        unsafe {
            std::env::remove_var("GG_CONFIG_DIR");
            std::env::remove_var("GG_CACHE_DIR");
        }
        let config = Config {
            instance: example_instance(),
            credential_store: Some(store),
            credential: OnceLock::new(),
            ..Config::with_token(String::new(), String::new(), UserConfig::default())
        };
        (dir, config)
    }

    /// GIVEN an auth_config.yaml with a clear-text token for the instance
    /// WHEN the token is read
    /// THEN it is the token of the file, reported as coming from the user config,
    /// and its read does not wait for the first use.
    #[test]
    fn a_cleartext_token_of_the_user_is_read() {
        let _guard = exclusive();
        let (_dir, config) = config_with_account("token: real-token-value\n    expire_at: null");

        assert!(!config.token_is_in_os_store());
        assert_eq!(config.token().expect("token"), "real-token-value");
        assert_eq!(config.token_source().expect("source"), "user config");
    }

    /// GIVEN an auth config whose only account expired in the past
    /// WHEN its token is read
    /// THEN it fails open with a "could not authenticate" warning.
    #[test]
    fn expired_account_fails_open_with_an_auth_warning() {
        let _guard = exclusive();
        let (_dir, config) =
            config_with_account("token: t\n    expire_at: '2020-01-01T00:00:00+00:00'");

        let read = config.token();

        assert!(
            matches!(&read, Err(error) if matches!(error.cause(), Cause::Unauthorized)),
            "expected a fail-open auth warning, got {read:?}"
        );
    }

    /// GIVEN an instance whose token should be in the OS credential store, and no
    /// item for it there
    /// WHEN its token is read
    /// THEN the read waits for the first use, every platform fails open with a
    /// credential store warning, never a panic, and the failed read is kept.
    #[test]
    fn a_failed_credential_store_read_is_kept() {
        let _guard = exclusive();
        let (_dir, config) = config_with_account("token: __KEYRING__");

        assert!(config.token_is_in_os_store());
        assert!(config.credential.get().is_none());
        let read = config.token();

        assert!(
            matches!(&read, Err(error) if matches!(error.cause(), Cause::CredentialStore(_))),
            "an absent item must fail open, got {read:?}"
        );
        assert!(config.credential.get().is_some());
    }

    /// GIVEN a token that should be in the OS credential store, and that is expired
    /// or kept out of the store by `GGSHIELD_NO_KEYRING`
    /// WHEN its token is read
    /// THEN the read does not wait for the first use and fails open with a "could
    /// not authenticate" warning.
    #[test]
    fn a_keyring_token_that_is_not_read_from_the_store_is_an_auth_failure() {
        let _guard = exclusive();
        let account = "token: __KEYRING__";
        let expired = "token: __KEYRING__\n    expire_at: '2020-01-01T00:00:00+00:00'";
        let auth_config = |account: &str| {
            format!(
                "instances:\n- url: https://example.invalid\n  accounts:\n  - {account}\n    \
                 token_name: test\n    type: PAT\n    workspace_id: 1\n"
            )
        };

        for (account, no_keyring) in [(account, true), (expired, false)] {
            let (_dir, config) = config_with_auth_config(&auth_config(account), no_keyring);
            let deferred = config.token_is_in_os_store();
            let read = config.token();
            // SAFETY: the guard above is held.
            unsafe { std::env::remove_var(NO_KEYRING_ENV_VAR) };

            assert!(!deferred, "{account}");
            assert!(
                matches!(&read, Err(error) if matches!(error.cause(), Cause::Unauthorized)),
                "expected a fail-open auth warning for {account}, got {read:?}"
            );
        }
    }

    /// GIVEN an auth_config.yaml that cannot be parsed
    /// WHEN the token is looked up
    /// THEN the read does not wait for the first use, and its error is a config
    /// file error, which the failure policy does not turn into an allowed or a
    /// blocked event.
    #[test]
    fn a_broken_auth_config_is_a_config_file_error() {
        let _guard = exclusive();
        let (_dir, config) = config_with_auth_config("instances: [this is: not valid\n", false);

        let deferred = config.token_is_in_os_store();
        let read = config.token();

        assert!(!deferred);
        assert!(
            matches!(
                &read,
                Err(error) if matches!(
                    error.cause(),
                    Cause::CredentialStore(CredentialStoreError::ConfigFile(_))
                )
            ),
            "{read:?}"
        );
    }
}
