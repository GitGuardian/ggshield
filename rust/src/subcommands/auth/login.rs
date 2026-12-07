//! `ggshield auth login`: gets a token for an instance and stores it.
//!
//! `--method token` checks a token that the person gives. `--method web` and
//! `--method oob` create a personal access token with OAuth: `web` opens the
//! browser and receives the code on a local server, `oob` asks the person to paste
//! the code.

mod api;
mod callback;
mod error;
mod oauth;

use std::fmt::Display;
use std::io::{IsTerminal, Read, stdin};
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use clap::error::ErrorKind;
use clap::{ArgAction, ArgMatches, Args, CommandFactory, ValueEnum};
use gg_credential_store::{
    MACHINE_TOKEN_PREFIX, OsStoreErrorReason, StoreOutcome, TokenInfo, TokenType,
};
use gg_url::{DashboardUrl, HttpUrl};
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::http::HeaderValue;
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_client::ureq::Client;
use gitguardian_client::{Error as ClientError, RetryPolicy};
use regex::Regex;

use crate::cli::{CommandInfo, GGShield};
use crate::config::{Config, Setting, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::Output;
use crate::services::Services;
use crate::subcommands::auth::login::api::{CurrentTokenDetails, TokenDetails};
pub use crate::subcommands::auth::login::error::LoginError;
use crate::subcommands::build_config_and_services;
use crate::telemetry::Telemetry;

/// The scopes that a login asks for, and that the missing-scopes warning checks.
const DEFAULT_SCOPES: [&str; 4] = [
    "scan",
    "honeytokens:check",
    "endpoints:send",
    "ai-discover:send",
];

/// The path of an SSO login page. Anything may follow the UUID.
static SSO_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/auth/sso/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        .expect("valid regex")
});

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Authentication method. `web` opens a browser and listens on localhost for
    /// the OAuth callback. `oob` (out-of-band) prints the authorize URL and prompts
    /// for the code shown by the dashboard — useful on headless machines (SSH
    /// sessions, containers, CI shells). `token` skips OAuth and reads a
    /// pre-existing token.
    #[arg(long, value_enum, default_value_t = Method::Web)]
    pub method: Method,
    /// Space-separated list of extra scopes to request in addition to the default
    /// scopes (scan, honeytokens:check, endpoints:send, ai-discover:send).
    #[arg(long, value_name = "SCOPES")]
    pub scopes: Option<String>,
    /// URL of your SSO login page to force the authentication flow through your
    /// workspace SSO.
    #[arg(long, value_name = "URL")]
    pub sso_url: Option<String>,
    /// Name of new token.
    #[arg(long, value_name = "TEXT")]
    pub token_name: Option<String>,
    /// Number of days before the token expires. 0 means the token never expires.
    #[arg(long, value_name = "DAYS")]
    pub lifetime: Option<u32>,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Method {
    Token,
    Web,
    Oob,
}

/// The instance that a login is for.
struct Target {
    instance: DashboardUrl,
    /// The origin of the instance that the command line names, with `--instance`
    /// or the SSO URL, as typed.
    cmdline_instance: Option<String>,
    /// The path of the login page on the dashboard.
    login_path: String,
}

/// An SSO login page.
#[derive(Debug, PartialEq, Eq)]
struct SsoUrl {
    /// `scheme://host[:port]`, without the default port.
    origin: String,
    /// The path, from `/auth/sso/`.
    path: String,
}

pub fn run(
    args: LoginArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    ExitCodePolicy::default().apply(run_command(&args, &sources, &command))
}

/// Logs in with the method of `args`, with the config and the services of `sources`.
fn run_command(
    args: &LoginArgs,
    sources: &Sources,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(sources)?;
    let (config, services) = (&config, &services);
    let telemetry = &Telemetry::new(command, config);
    let output = Output::new(None);
    match args.method {
        Method::Token => {
            if args.sso_url.is_some() {
                return Err(usage_error(
                    "Invalid value for sso-url: --sso-url is reserved for the web login method.",
                ));
            }
            if args.scopes.is_some() {
                return Err(usage_error(
                    "Invalid value for scopes: --scopes is reserved for the web login method.",
                ));
            }
            let cmdline_instance = instance_option(sources)?
                .map(|raw| origin_of(&raw))
                .transpose()?;
            let target = Target {
                instance: config.instance.value().clone(),
                cmdline_instance,
                login_path: String::new(),
            };
            token_login(services, telemetry, &target, &output)
        }
        Method::Web | Method::Oob => {
            let target = oauth_target(sources, config, args.sso_url.as_deref())?;
            oauth::login(services, config, telemetry, args, &target, &output)
        }
    }
}

/// Logs in with a token that the person gives: on stdin, or else at a prompt.
fn token_login(
    services: &Services,
    telemetry: &Telemetry,
    target: &Target,
    output: &Output,
) -> Result<ExitCode, Error> {
    let instance = &target.instance;
    let token = read_token(services, output)?;
    refuse_machine_token(&token)?;
    // The API key goes in a header, which cannot hold a control character.
    if HeaderValue::try_from(format!("Token {token}")).is_err() {
        return Err(Cause::Unauthorized.into());
    }
    let client = login_client(services, telemetry, instance, &token)?;
    let details = match client.send(&CurrentTokenDetails) {
        Ok(Some(details)) => details,
        Ok(None) => return Err(Cause::Unauthorized.into()),
        Err(ClientError::Ureq(error)) if is_name_resolution_failure(&error) => {
            return Err(usage_error(format!("Invalid instance: {instance}.")));
        }
        Err(error) => return Err(connection_error(error, instance)),
    };
    if !details.scope.iter().any(|scope| scope == "scan") {
        return Err(Cause::MissingScopes(vec![ApiTokenScope::Scan]).into());
    }
    save_token(services, instance, &token, &details)?;
    output.text("Authentication was successful.")?;
    print_default_instance_message(target, output)?;
    warn_missing_scopes(services, &client);
    Ok(ExitCode::Success)
}

/// Returns a client for `instance` that sends `token` and does not retry, as
/// Python sends each request of a login once: a mistyped instance fails at once.
fn login_client(
    services: &Services,
    telemetry: &Telemetry,
    instance: &DashboardUrl,
    token: &str,
) -> Result<Client, Error> {
    Ok(services
        .client_for(instance, token, telemetry)?
        .with_retry_policy(RetryPolicy::new(0)))
}

/// Returns the token on stdin if stdin is not a terminal and the token is not
/// empty, or else the token that the person types at a prompt.
fn read_token(services: &Services, output: &Output) -> Result<String, Error> {
    let input = stdin();
    if !input.is_terminal() {
        let mut bytes = Vec::new();
        input.lock().read_to_end(&mut bytes).map_err(Cause::Input)?;
        let token = String::from_utf8_lossy(&bytes).trim().to_owned();
        if !token.is_empty() {
            return Ok(token);
        }
    }
    prompt(services, output, "Enter your GitGuardian API token")
}

/// Asks for a secret at a hidden prompt. At the end of the input, prints an empty
/// line on stdout and aborts, as Python does.
fn prompt(services: &Services, output: &Output, text: &str) -> Result<String, Error> {
    match services.ui.prompt_hidden(text).map_err(Cause::Input)? {
        Some(answer) => Ok(answer),
        None => {
            output.text("")?;
            Err(Cause::Aborted.into())
        }
    }
}

/// Fails for a machine token: login stores personal access tokens only.
fn refuse_machine_token(token: &str) -> Result<(), Error> {
    if token.starts_with(MACHINE_TOKEN_PREFIX) {
        return Err(LoginError::MachineToken.into());
    }
    Ok(())
}

/// Whether a request failed because the host name could not be resolved. The
/// resolver of the standard library reports it as an I/O error with its own text,
/// or with the Windows error `WSAHOST_NOT_FOUND`.
fn is_name_resolution_failure(error: &ureq::Error) -> bool {
    const WSAHOST_NOT_FOUND: i32 = 11001;
    match error {
        ureq::Error::HostNotFound => true,
        ureq::Error::Io(error) => {
            (cfg!(windows) && error.raw_os_error() == Some(WSAHOST_NOT_FOUND))
                || error
                    .to_string()
                    .contains("failed to lookup address information")
        }
        _ => false,
    }
}

/// The error of a request to `instance` that failed.
fn connection_error(error: ClientError, instance: &DashboardUrl) -> Error {
    match error {
        ClientError::Ureq(_) => Error::from(Cause::ApiClient(error))
            .context(format!("Failed to connect to {instance}.")),
        error => Error::from(Cause::from(error)).context(format!(
            "Unexpected answer from {instance}. Check your instance URL settings."
        )),
    }
}

/// Stores `token` for `instance` with its `details`, and returns its expiry date.
/// Warns if the OS store refused the token, which is then in clear text in a file.
fn save_token(
    services: &Services,
    instance: &DashboardUrl,
    token: &str,
    details: &TokenDetails,
) -> Result<Option<DateTime<FixedOffset>>, Error> {
    let expire_at = details.expire_at.as_deref().map(parse_expiry).transpose()?;
    let info = TokenInfo {
        token_type: TokenType::from(details.token_type.as_str()),
        expire_at: expire_at.map(|date| date.with_timezone(&Utc)),
        workspace_id: details.account_id,
        name: details.name.clone(),
        scopes: Vec::new(),
    };
    let outcome = services
        .credential_store
        .store_interactive(instance, token, &info)?;
    if let StoreOutcome::UserFile { reason, path } = outcome {
        let detail = match reason {
            OsStoreErrorReason::Locked => Some("it is locked".to_owned()),
            OsStoreErrorReason::Refused(detail) => Some(detail),
            OsStoreErrorReason::Disabled
            | OsStoreErrorReason::Unavailable(_)
            | OsStoreErrorReason::UnsupportedCaller => None,
        };
        if let Some(detail) = detail {
            services.ui.warning(format!(
                "Could not store the token for '{instance}' in the {OS_STORE} ({detail}). It is \
                 saved in clear text in {}. {OS_STORE_REMEDY}",
                path.display()
            ));
        }
    }
    Ok(expire_at)
}

/// The name of the credential store of the OS.
#[cfg(target_os = "macos")]
const OS_STORE: &str = "macOS Keychain";
#[cfg(windows)]
const OS_STORE: &str = "Windows Credential Manager";
#[cfg(target_os = "linux")]
const OS_STORE: &str = "Secret Service";
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
const OS_STORE: &str = "OS credential store";

/// How to move a token from the file to the credential store of the OS.
#[cfg(target_os = "macos")]
const OS_STORE_REMEDY: &str = "To move it to the Keychain, unlock it with `security \
                               unlock-keychain` and run `ggshield auth login` again.";
#[cfg(windows)]
const OS_STORE_REMEDY: &str = "To move it, make the Windows Credential Manager available and \
                               run `ggshield auth login` again.";
#[cfg(target_os = "linux")]
const OS_STORE_REMEDY: &str =
    "To move it, make the Secret Service available and run `ggshield auth login` again.";
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
const OS_STORE_REMEDY: &str = "To move it, make the OS credential store available and run \
                               `ggshield auth login` again.";

/// Parses the expiry date of a token, keeping its offset. As Python's
/// `fromisoformat`, also accepts a date and time without an offset, read as UTC,
/// and a date alone, at midnight UTC.
fn parse_expiry(text: &str) -> Result<DateTime<FixedOffset>, Error> {
    if let Ok(date) = DateTime::parse_from_rfc3339(text) {
        return Ok(date);
    }
    let naive = [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ]
    .iter()
    .find_map(|format| NaiveDateTime::parse_from_str(text, format).ok())
    .or_else(|| {
        NaiveDate::parse_from_str(text, "%Y-%m-%d")
            .ok()
            .map(|date| date.and_time(NaiveTime::MIN))
    });
    naive
        .map(|date| date.and_utc().fixed_offset())
        .ok_or_else(|| {
            Cause::UnexpectedResponse(serde::de::Error::custom(format!(
                "invalid expiry date: {text}"
            )))
            .into()
        })
}

/// Returns a date as `June 5, 2099`, in its own offset.
fn pretty_date(date: &DateTime<FixedOffset>) -> String {
    format!("{} {}, {}", date.format("%B"), date.day(), date.year())
}

/// Warns about the default scopes that the token of `client` lacks. Says nothing
/// if the scopes cannot be read: the login already succeeded.
fn warn_missing_scopes(services: &Services, client: &Client) {
    let Ok(token) = client.send(&RetrieveCurrentApiToken) else {
        return;
    };
    let granted: Vec<String> = token.scopes.iter().map(ToString::to_string).collect();
    let missing = missing_scopes(&granted);
    if !missing.is_empty() {
        services.ui.warning(format!(
            "the following scopes were not granted: {}.\nSome features may require \
             additional permissions at runtime.\nContact your workspace administrator if \
             you need access.",
            missing.join(", ")
        ));
    }
}

/// The default scopes, in their order, that are not in `granted`.
fn missing_scopes(granted: &[String]) -> Vec<&'static str> {
    DEFAULT_SCOPES
        .into_iter()
        .filter(|scope| !granted.iter().any(|granted| granted == scope))
        .collect()
}

/// Tells how to make the instance of the command line the default one, unless it
/// already is.
fn print_default_instance_message(target: &Target, output: &Output) -> Result<(), Error> {
    match target.cmdline_instance.as_deref() {
        Some(origin) if origin != DashboardUrl::default().to_string() => output.text(&format!(
            "\nTo make ggshield always use this instance, run \"ggshield config set \
             instance {origin}\"."
        )),
        _ => Ok(()),
    }
}

/// The instance and the login page of a web or oob login. The SSO URL gives the
/// instance unless `--instance` does, and then both must name the same origin.
fn oauth_target(
    sources: &Sources,
    config: &Config,
    sso_url: Option<&str>,
) -> Result<Target, Error> {
    let instance_option = instance_option(sources)?;
    let Some(sso) = sso_url.map(parse_sso_url).transpose()? else {
        return Ok(Target {
            instance: config.instance.value().clone(),
            cmdline_instance: instance_option.map(|raw| origin_of(&raw)).transpose()?,
            login_path: "auth/login".to_owned(),
        });
    };
    let Some(raw) = instance_option else {
        let instance = sso
            .origin
            .parse::<DashboardUrl>()
            .map_err(|error| match error {
                gg_url::Error::PlaintextRefused => Error::from(Cause::InvalidUrlScheme {
                    kind: "dashboard",
                    url: sso.origin.clone(),
                }),
                _ => invalid_sso_url(),
            })?;
        return Ok(Target {
            instance,
            cmdline_instance: Some(sso.origin),
            login_path: sso.path,
        });
    };
    let same_origin = raw
        .parse::<HttpUrl>()
        .is_ok_and(|url| url.origin().ascii_serialization() == sso.origin);
    if !same_origin {
        return Err(LoginError::SsoUrlMismatch.into());
    }
    Ok(Target {
        instance: config.instance.value().clone(),
        cmdline_instance: Some(origin_of(&raw)?),
        login_path: sso.path,
    })
}

/// The value of `--instance` as typed, if it is not empty.
fn instance_option(sources: &Sources) -> Result<Option<String>, Error> {
    let option = sources.setting::<String, _>(Setting::new().option("instance"))?;
    Ok(option.value().filter(|raw| !raw.is_empty()).cloned())
}

/// The `scheme://host[:port]` of an instance URL, without the default port.
/// Fails unless it is an HTTP or HTTPS URL with a host.
fn origin_of(raw: &str) -> Result<String, Error> {
    raw.parse::<HttpUrl>()
        .map(|url| url.origin().ascii_serialization())
        .map_err(|_| usage_error("Invalid value for instance: Please provide a valid URL."))
}

/// Parses an SSO URL: an HTTP or HTTPS URL whose path starts with `/auth/sso/`
/// and a lowercase UUID. One trailing `/` is removed from the path.
fn parse_sso_url(raw: &str) -> Result<SsoUrl, Error> {
    let url = raw.parse::<HttpUrl>().map_err(|_| invalid_sso_url())?;
    let path = url.path();
    let path = path.strip_suffix('/').unwrap_or(path);
    if !SSO_PATH.is_match(path) {
        return Err(invalid_sso_url());
    }
    Ok(SsoUrl {
        origin: url.origin().ascii_serialization(),
        path: path.to_owned(),
    })
}

fn invalid_sso_url() -> Error {
    usage_error("Invalid value for sso-url: Please provide a valid SSO URL.")
}

/// A usage error of `ggshield auth login`, which clap prints with the usage.
fn usage_error(message: impl Display) -> Error {
    let mut command = GGShield::command();
    command.build();
    let login = command
        .find_subcommand_mut("auth")
        .and_then(|auth| auth.find_subcommand_mut("login"));
    match login {
        Some(login) => login.error(ErrorKind::ValueValidation, message).into(),
        None => command.error(ErrorKind::ValueValidation, message).into(),
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN the value of `--instance`
    /// WHEN its origin is read
    /// THEN it is its scheme, host and port, in lowercase and without the default
    /// port, and a value without them is an error.
    #[parameterized(
        v1_path = { "https://x.com/v1/", Some("https://x.com") },
        other_path = { "https://x.com/a/b", Some("https://x.com") },
        loopback = { "http://localhost:9", Some("http://localhost:9") },
        uppercase = { "HTTPS://X.com", Some("https://x.com") },
        default_port = { "https://x.com:443", Some("https://x.com") },
        with_query = { "https://x.com?a=1", Some("https://x.com") },
        not_http = { "ftp://x.com", None },
        not_a_url = { "not-a-url", None },
        no_scheme = { "localhost:8000", None },
        empty_host = { "https:///path", Some("https://path") },
    )]
    fn the_origin_of_an_instance(raw: &str, expected: Option<&str>) {
        assert_eq!(origin_of(raw).ok().as_deref(), expected);
    }

    /// GIVEN an SSO URL
    /// WHEN it is parsed
    /// THEN it needs a lowercase UUID after `/auth/sso/`, keeps what follows it, and
    /// loses a trailing `/`.
    #[parameterized(
        valid = {
            "https://gg.example.com/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab",
            Some(("https://gg.example.com", "/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab"))
        },
        trailing_path = {
            "https://gg.example.com/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab/extra",
            Some(("https://gg.example.com", "/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab/extra"))
        },
        trailing_slash = {
            "https://gg.example.com/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab/",
            Some(("https://gg.example.com", "/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab"))
        },
        uppercase = { "https://gg.example.com/auth/sso/0A1B2C3D-0000-4000-8000-0123456789AB", None },
        no_uuid = { "https://gg.example.com/auth/sso/", None },
        no_scheme = { "gg.example.com/auth/sso/0a1b2c3d-0000-4000-8000-0123456789ab", None },
    )]
    fn an_sso_url(raw: &str, expected: Option<(&str, &str)>) {
        let expected = expected.map(|(origin, path)| SsoUrl {
            origin: origin.to_owned(),
            path: path.to_owned(),
        });

        assert_eq!(parse_sso_url(raw).ok(), expected);
    }

    /// GIVEN the scopes that a token grants
    /// WHEN the missing default scopes are listed
    /// THEN they keep the default order, and other scopes do not matter.
    #[parameterized(
        all = { &["ai-discover:send", "endpoints:send", "honeytokens:check", "scan", "extra"], &[] },
        none = { &[], &["scan", "honeytokens:check", "endpoints:send", "ai-discover:send"] },
        some = { &["endpoints:send", "extra"], &["scan", "honeytokens:check", "ai-discover:send"] },
    )]
    fn the_missing_scopes(granted: &[&str], expected: &[&str]) {
        let granted: Vec<String> = granted.iter().map(|scope| (*scope).to_owned()).collect();

        assert_eq!(missing_scopes(&granted), expected);
    }

    /// GIVEN an expiry date with an offset
    /// WHEN it is shown
    /// THEN it is the date in that offset, without zero padding.
    #[parameterized(
        negative_offset = { "2099-06-15T23:30:00-05:00", "June 15, 2099" },
        utc = { "2099-06-05T00:00:00Z", "June 5, 2099" },
        fraction = { "2099-12-31T23:59:59.123456+01:00", "December 31, 2099" },
        without_offset = { "2099-06-15T23:30:00", "June 15, 2099" },
        date_alone = { "2099-06-05", "June 5, 2099" },
    )]
    fn a_pretty_date(text: &str, expected: &str) {
        let date = parse_expiry(text).expect("date");

        assert_eq!(pretty_date(&date), expected);
    }

    /// GIVEN an expiry date that is not a date
    /// WHEN it is parsed
    /// THEN it is refused.
    #[test]
    fn an_invalid_expiry_is_refused() {
        assert!(parse_expiry("tomorrow").is_err());
    }
}
