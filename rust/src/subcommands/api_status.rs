//! `ggshield api-status`: the status of the API, its versions, and where the
//! instance and the API key come from.

use anstyle::{AnsiColor, Style};
use clap::{ArgAction, ArgMatches, Args};
use gg_credential_store::{ReadRequest, Source};
use gg_url::DashboardUrl;
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::api::v1::health::CheckHealth;
use gitguardian_api::bytes::Bytes;
use gitguardian_api::error::{ApiError, BuildError};
use gitguardian_api::http::header::CONTENT_TYPE;
use gitguardian_api::http::{Request, Response, StatusCode};
use gitguardian_api::versions::Versions;
use gitguardian_api::{ApiCall, ApiConfig};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::cli::CommandInfo;
use crate::config::{Config, ConfigParameterValue, Sources};
use crate::error::Error;
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::{Format, FormatArgs, Output, styled};
use crate::services::Services;
use crate::subcommands::build_config_and_services;
use crate::telemetry::Telemetry;

/// The labels of the text output.
const KEY: Style = AnsiColor::BrightWhite.on_default().bold();
/// A healthy instance.
const HEALTHY: Style = AnsiColor::Green.on_default();
/// An unhealthy instance.
const UNHEALTHY: Style = AnsiColor::Red.on_default();

#[derive(Debug, Args)]
pub struct ApiStatusArgs {
    #[command(flatten)]
    format: FormatArgs,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Where the instance or the API key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigSource {
    CmdOption,
    DotEnv,
    EnvVar,
    Keyring,
    UserConfig,
    Default,
}

impl ConfigSource {
    /// The name in the JSON output.
    fn name(self) -> &'static str {
        match self {
            Self::CmdOption => "CMD_OPTION",
            Self::DotEnv => "DOTENV",
            Self::EnvVar => "ENV_VAR",
            Self::Keyring => "KEYRING",
            Self::UserConfig => "USER_CONFIG",
            Self::Default => "DEFAULT",
        }
    }

    /// The description in the text output.
    fn description(self) -> &'static str {
        match self {
            Self::CmdOption => "command line option",
            Self::DotEnv => ".env file",
            Self::EnvVar => "environment variable",
            Self::Keyring => "keyring",
            Self::UserConfig => "user config",
            Self::Default => "default",
        }
    }
}

impl<T> From<&ConfigParameterValue<T>> for ConfigSource {
    fn from(value: &ConfigParameterValue<T>) -> Self {
        match value {
            ConfigParameterValue::CommandArg(_) => Self::CmdOption,
            ConfigParameterValue::DotEnv(_) => Self::DotEnv,
            ConfigParameterValue::ProcessEnv(_) => Self::EnvVar,
            ConfigParameterValue::LocalConfig(_) | ConfigParameterValue::GlobalConfig(_) => {
                Self::UserConfig
            }
        }
    }
}

/// The OS store is the keyring and a file is the user config. `api-status` asks
/// for neither the machine token nor an explicit token: they map to their nearest
/// source.
impl From<Source> for ConfigSource {
    fn from(source: Source) -> Self {
        match source {
            Source::UserOsStore { .. } | Source::MachineOsStore { .. } => Self::Keyring,
            Source::UserFile { .. } | Source::MachineFile { .. } => Self::UserConfig,
            Source::Explicit => Self::EnvVar,
        }
    }
}

pub fn run(
    args: ApiStatusArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(run_command(&args, matches, &command))
}

/// Shows the status of the API, with the config and the services of the sources of
/// `matches`.
fn run_command(
    args: &ApiStatusArgs,
    matches: ArgMatches,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(&Sources::load(matches)?)?;
    let (instance, instance_source) = match config.instance.values().first() {
        Some(value) => (value.get(), ConfigSource::from(value)),
        None => (config.instance.value(), ConfigSource::Default),
    };
    let (api_key, api_key_source) = api_key(&services, &config)?;
    let telemetry = Telemetry::new(command, &config);
    let client = services
        .api_client(&config, &telemetry)
        .token(&api_key)
        .build()?;

    let health = client.send(&CheckHealthAnyStatus)?;
    let token = if is_unavailable(health.status) {
        None
    } else {
        client.send(&CurrentTokenIfReadable)?
    };

    let output = Output::new(None);
    match args.format.format() {
        Format::Json => output.json(&json_output(
            &health,
            token.as_ref(),
            instance,
            instance_source,
            api_key_source,
        ))?,
        Format::Text => output.text(&text_output(
            &health,
            token.as_ref(),
            instance,
            instance_source,
            api_key_source,
        ))?,
    }
    Ok(ExitCode::Success)
}

/// Returns whether `status` says that the server is unavailable. The client
/// retries these statuses until it gives up, so a token request would wait as
/// long again, and could not be answered either.
fn is_unavailable(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    )
}

/// Returns the API key and its source: `GITGUARDIAN_API_KEY`, or else the token of
/// the user for the instance. The machine token is not read.
fn api_key(services: &Services, config: &Config) -> Result<(String, ConfigSource), Error> {
    if let Some(value) = config.api_key.values().first() {
        return Ok((value.get().expose().to_owned(), ConfigSource::from(value)));
    }
    let request = ReadRequest::default().with_skip_machine_token(true);
    let credential = services.read_token(config.instance.value(), &request)?;
    Ok((credential.token, ConfigSource::from(credential.source)))
}

/// What `GET /v1/health` answered, whatever its status.
#[derive(Debug, PartialEq, Eq)]
struct Health {
    status: StatusCode,
    detail: String,
    versions: Versions,
}

/// `GET /v1/health`. Unlike `CheckHealth`, an answer with any status or content
/// type is a result: a rejected key, an unavailable API or the HTML page of a
/// proxy is a status to show, not an error.
struct CheckHealthAnyStatus;

impl ApiCall for CheckHealthAnyStatus {
    type Output = Health;

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        CheckHealth.build(config)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        Ok(Health {
            status: response.status(),
            detail: detail(&response),
            versions: Versions::from_headers(response.headers()),
        })
    }
}

/// The fields of the current token that the output shows. Only these are read: a
/// token type or status that a newer API adds must not fail the command.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct CurrentToken {
    workspace_id: u64,
    #[serde(default)]
    scopes: Vec<String>,
}

/// `GET /v1/api_tokens/self`. `None` unless the API answers 200 with JSON: the
/// token may not be allowed to read itself, and the status is still shown.
struct CurrentTokenIfReadable;

impl ApiCall for CurrentTokenIfReadable {
    type Output = Option<CurrentToken>;

    fn build(&self, config: &ApiConfig) -> Result<Request<Bytes>, BuildError> {
        RetrieveCurrentApiToken.build(config)
    }

    fn parse(&self, response: Response<Bytes>) -> Result<Self::Output, ApiError> {
        if response.status() != StatusCode::OK || !is_json(&response) {
            return Ok(None);
        }
        serde_json::from_slice(response.body())
            .map(Some)
            .map_err(|source| ApiError::Deserialize {
                status: response.status(),
                body: response.body().clone(),
                source,
            })
    }
}

fn is_json(response: &Response<Bytes>) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
}

/// The message of a response: the `error` or `detail` string of a JSON object, or
/// else the whole body, for example the HTML page of a proxy.
fn detail(response: &Response<Bytes>) -> String {
    if is_json(response)
        && let Ok(Value::Object(fields)) = serde_json::from_slice(response.body())
    {
        for key in ["error", "detail"] {
            if let Some(Value::String(message)) = fields.get(key) {
                return message.clone();
            }
        }
    }
    String::from_utf8_lossy(response.body()).into_owned()
}

fn json_output(
    health: &Health,
    token: Option<&CurrentToken>,
    instance: &DashboardUrl,
    instance_source: ConfigSource,
    api_key_source: ConfigSource,
) -> Value {
    let mut output = json!({
        "detail": health.detail,
        "status_code": health.status.as_u16(),
        "app_version": health.versions.app_version,
        "secrets_engine_version": health.versions.secrets_engine_version,
        "instance": instance.to_string(),
        "instance_source": instance_source.name(),
        "api_key_source": api_key_source.name(),
    });
    if let Some(token) = token {
        output["token_scopes"] = json!(token.scopes);
        output["workspace_id"] = json!(token.workspace_id);
    }
    output
}

fn text_output(
    health: &Health,
    token: Option<&CurrentToken>,
    instance: &DashboardUrl,
    instance_source: ConfigSource,
    api_key_source: ConfigSource,
) -> String {
    let version = |version: &Option<String>| {
        version
            .as_deref()
            .filter(|version| !version.is_empty())
            .unwrap_or("Unknown")
            .to_owned()
    };
    let status = if health.status == StatusCode::OK {
        styled("healthy", HEALTHY)
    } else {
        styled(&format!("unhealthy ({})", health.detail), UNHEALTHY)
    };
    let key = |label: &str| styled(label, KEY);
    let mut output = format!("{} {instance}\n", key("API URL:"));
    if let Some(token) = token {
        output += &format!("{} {}\n", key("Workspace ID:"), token.workspace_id);
    }
    output += &format!("{} {status}\n", key("Status:"));
    output += &format!(
        "{} {}\n",
        key("App version:"),
        version(&health.versions.app_version)
    );
    output += &format!(
        "{} {}\n\n",
        key("Secrets engine version:"),
        version(&health.versions.secrets_engine_version)
    );
    output += &format!(
        "{} {}\n",
        key("Instance source:"),
        instance_source.description()
    );
    output += &format!(
        "{} {}\n",
        key("API key source:"),
        api_key_source.description()
    );
    if let Some(token) = token {
        output += &format!("{} {}\n", key("Token scopes:"), token.scopes.join(", "));
    }
    output
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use yare::parameterized;

    use super::*;
    use crate::cli::{GGShield, Subcommand};

    fn response(status: StatusCode, content_type: &str, body: &'static str) -> Response<Bytes> {
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, content_type)
            .body(Bytes::from_static(body.as_bytes()))
            .expect("response")
    }

    /// GIVEN a response of the API
    /// WHEN its detail is read
    /// THEN it is the `error` string, else the `detail` string, of a JSON object,
    /// or else the whole body.
    #[parameterized(
        error_before_detail = { "application/json", r#"{"detail": "d", "error": "e"}"#, "e" },
        detail_only = { "application/json", r#"{"detail": "d"}"#, "d" },
        error_not_a_string = { "application/json", r#"{"error": 1, "detail": "d"}"#, "d" },
        no_message = { "application/json", r#"{"other": "o"}"#, r#"{"other": "o"}"# },
        not_an_object = { "application/json", r#"["d"]"#, r#"["d"]"# },
        with_charset = { "application/json; charset=utf-8", r#"{"detail": "d"}"#, "d" },
        uppercase = { "Application/JSON", r#"{"detail": "d"}"#, "d" },
        html = { "text/html", "<html>Bad gateway</html>", "<html>Bad gateway</html>" },
        json_body_of_another_type = { "text/plain", r#"{"detail": "d"}"#, r#"{"detail": "d"}"# },
    )]
    fn the_detail_of_a_response(content_type: &str, body: &'static str, expected: &str) {
        let response = response(StatusCode::BAD_GATEWAY, content_type, body);

        assert_eq!(detail(&response), expected);
    }

    /// GIVEN a healthy and an unhealthy instance
    /// WHEN the text output is built
    /// THEN the labels are bold bright white, and the status is green when healthy
    /// and red when not. `Output` drops the colors when stdout is not a terminal.
    #[parameterized(
        healthy = { StatusCode::OK, styled("healthy", HEALTHY) },
        unhealthy = {
            StatusCode::UNAUTHORIZED,
            styled("unhealthy (Invalid API key.)", UNHEALTHY)
        },
    )]
    fn the_text_output_is_colored_as_in_python(status: StatusCode, expected_status: String) {
        let health = Health {
            status,
            detail: "Invalid API key.".to_owned(),
            versions: Versions::default(),
        };

        let output = text_output(
            &health,
            None,
            &DashboardUrl::default(),
            ConfigSource::Default,
            ConfigSource::EnvVar,
        );

        let first_lines: Vec<&str> = output.lines().take(2).collect();
        assert_eq!(
            first_lines,
            [
                format!(
                    "{} https://dashboard.gitguardian.com",
                    styled("API URL:", KEY)
                ),
                format!("{} {expected_status}", styled("Status:", KEY)),
            ]
        );
    }

    /// GIVEN the format options of a command line
    /// WHEN the command line is parsed
    /// THEN the output is JSON if the last of `--json` and `--format` asks for it.
    #[parameterized(
        no_option = { &[], false },
        json = { &["--json"], true },
        format_json = { &["--format", "json"], true },
        format_text = { &["--format", "text"], false },
        json_then_format_text = { &["--json", "--format", "text"], false },
        format_text_then_json = { &["--format", "text", "--json"], true },
        format_json_then_text = { &["--format", "json", "--format", "text"], false },
    )]
    fn the_last_format_option_wins(options: &[&str], expected: bool) {
        let arguments = ["ggshield", "api-status"].iter().chain(options);
        let Subcommand::ApiStatus(args) = GGShield::try_parse_from(arguments)
            .expect("arguments")
            .command
        else {
            panic!("not api-status");
        };

        assert_eq!(args.format.format() == Format::Json, expected);
    }

    /// GIVEN the source of a token of the credential store
    /// WHEN it is shown
    /// THEN the OS store is the keyring and a file is the user config.
    #[parameterized(
        user_os_store = { Source::UserOsStore { machine_token_skipped: None }, ConfigSource::Keyring },
        user_file = { Source::UserFile { machine_token_skipped: None }, ConfigSource::UserConfig },
        machine_os_store = { Source::MachineOsStore { machine_id: "id".into() }, ConfigSource::Keyring },
        machine_file = { Source::MachineFile { machine_id: "id".into() }, ConfigSource::UserConfig },
        explicit = { Source::Explicit, ConfigSource::EnvVar },
    )]
    fn the_source_of_a_stored_token(source: Source, expected: ConfigSource) {
        assert_eq!(ConfigSource::from(source), expected);
    }

    /// GIVEN the API answers 200 with the current token, of a type and a status that
    /// this version does not know
    /// WHEN the answer is parsed
    /// THEN the workspace and the scopes are read.
    #[test]
    fn a_token_of_an_unknown_type_is_read() {
        let response = response(
            StatusCode::OK,
            "application/json",
            r#"{"id": "5ddaad0c-5a0c-4674-beb5-1cd198d13360", "name": "token",
                "workspace_id": 42, "type": "new_type", "status": "new_status",
                "created_at": "2026-01-01T00:00:00Z", "scopes": ["scan", "new:scope"]}"#,
        );

        let token = CurrentTokenIfReadable.parse(response).expect("token");

        assert_eq!(
            token,
            Some(CurrentToken {
                workspace_id: 42,
                scopes: vec!["scan".into(), "new:scope".into()],
            })
        );
    }

    /// GIVEN the API does not answer 200 with JSON to the request for the current
    /// token
    /// WHEN the answer is parsed
    /// THEN there is no token, and no error: the status is still shown.
    #[parameterized(
        forbidden = { StatusCode::FORBIDDEN, "application/json", r#"{"detail": "Forbidden"}"# },
        unauthorized = { StatusCode::UNAUTHORIZED, "application/json", r#"{"detail": "Invalid API key."}"# },
        html = { StatusCode::OK, "text/html", "<html>Proxy</html>" },
    )]
    fn an_unreadable_token_is_none(status: StatusCode, content_type: &str, body: &'static str) {
        let token = CurrentTokenIfReadable
            .parse(response(status, content_type, body))
            .expect("no error");

        assert_eq!(token, None);
    }

    /// GIVEN the status of the health check
    /// WHEN it is checked
    /// THEN only the statuses that the client retries say the server is unavailable.
    #[parameterized(
        bad_gateway = { StatusCode::BAD_GATEWAY, true },
        service_unavailable = { StatusCode::SERVICE_UNAVAILABLE, true },
        gateway_timeout = { StatusCode::GATEWAY_TIMEOUT, true },
        internal_server_error = { StatusCode::INTERNAL_SERVER_ERROR, false },
        unauthorized = { StatusCode::UNAUTHORIZED, false },
        ok = { StatusCode::OK, false },
    )]
    fn an_unavailable_server(status: StatusCode, expected: bool) {
        assert_eq!(is_unavailable(status), expected);
    }

    /// GIVEN the API answers 200 with JSON that is not a token
    /// WHEN the answer is parsed
    /// THEN it is an error.
    #[test]
    fn an_invalid_token_is_an_error() {
        let response = response(
            StatusCode::OK,
            "application/json",
            r#"{"workspace_id": "x"}"#,
        );

        let error = CurrentTokenIfReadable.parse(response).expect_err("error");

        assert!(matches!(
            error,
            ApiError::Deserialize {
                status: StatusCode::OK,
                ..
            }
        ));
    }
}
