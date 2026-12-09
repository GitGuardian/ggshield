//! The OAuth login of `ggshield auth login`: `--method web` and `--method oob`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, FixedOffset, Local};
use gg_credential_store::{Cause as StoreCause, Location, ReadRequest, Setting};
use gg_url::DashboardUrl;
use gitguardian_api::api::v1::metadata::RetrieveMetadata;
use gitguardian_api::api::v1::oauth::CreateOAuthToken;
use gitguardian_api::api::v1::token::RetrieveTokenDetails;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_client::Error as ClientError;
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::output::Output;
use crate::services::Services;
use crate::subcommands::auth::login::callback::CallbackServer;
use crate::subcommands::auth::login::{
    DEFAULT_SCOPES, LoginArgs, LoginError, Method, Target, connection_error, login_client,
    pretty_date, print_default_instance_message, prompt, refuse_machine_token, save_token,
    warn_missing_scopes,
};
use crate::telemetry::Telemetry;
use crate::utils::browser;

/// The OAuth client of ggshield.
const CLIENT_ID: &str = "ggshield_oauth";

/// The redirect URI of the out-of-band flow: the dashboard shows the code.
const OOB_REDIRECT_URI: &str = "urn:ietf:wg:oauth:2.0:oob";

/// The characters of a PKCE verifier.
const VERIFIER_CHARACTERS: &[u8; 66] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

/// The length of a PKCE verifier.
const VERIFIER_LENGTH: usize = 128;

/// The number of random bytes of a state.
const STATE_BYTES: usize = 32;

/// A PKCE verifier and its S256 challenge.
pub(super) struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    /// Returns a random verifier of 128 characters, and its challenge.
    fn generate() -> Result<Self, Error> {
        let mut verifier = String::with_capacity(VERIFIER_LENGTH);
        let mut bytes = [0u8; 64];
        while verifier.len() < VERIFIER_LENGTH {
            getrandom::getrandom(&mut bytes).map_err(|_| Error::from(Cause::Internal))?;
            // 198 is a multiple of 66: the bytes kept give each character the same
            // chance.
            for byte in bytes.iter().filter(|byte| **byte < 198) {
                if verifier.len() < VERIFIER_LENGTH {
                    verifier.push(char::from(VERIFIER_CHARACTERS[usize::from(byte % 66)]));
                }
            }
        }
        Ok(Self {
            challenge: challenge_of(&verifier),
            verifier,
        })
    }
}

/// Returns a random state, base64url without padding.
fn random_state() -> Result<String, Error> {
    let mut bytes = [0u8; STATE_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::from(Cause::Internal))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The S256 challenge of a PKCE verifier.
fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// The token that a login created.
struct Claimed {
    token: String,
    expire_at: Option<DateTime<FixedOffset>>,
    downsized: bool,
}

/// What a login asks the dashboard for.
struct LoginRequest<'a> {
    target: &'a Target,
    token_name: String,
    lifetime: Option<u32>,
    scope: String,
    state: String,
    pkce: Pkce,
}

/// Logs in with OAuth, unless a valid token is already stored.
pub(super) fn login(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    args: &LoginArgs,
    target: &Target,
    output: &Output,
) -> Result<ExitCode, Error> {
    let instance = &target.instance;
    let existing = existing_token(services, config, telemetry, instance)?;
    if existing != ExistingToken::Missing {
        // Writes the file again, as Python does, which adds the missing keys.
        let store = &services.credential_store;
        store.set_setting(Setting::DefaultTokenLifetime {
            instance: None,
            days: store.default_token_lifetime(None)?,
        })?;
        output.text(&match existing {
            ExistingToken::ExpiresOn(date) => format!(
                "ggshield is already authenticated until {}",
                pretty_date(&date)
            ),
            _ => "ggshield is already authenticated without an expiry date".to_owned(),
        })?;
        return Ok(ExitCode::Success);
    }

    let token_name = args
        .token_name
        .clone()
        .unwrap_or_else(|| format!("ggshield token {}", Local::now().format("%Y-%m-%d")));
    let lifetime = match args.lifetime {
        Some(days) => Some(days),
        None => services
            .credential_store
            .default_token_lifetime(Some(instance))?,
    };
    let request = LoginRequest {
        target,
        state: random_state()?,
        token_name,
        lifetime,
        scope: requested_scopes(args.scopes.as_deref()),
        pkce: Pkce::generate()?,
    };
    let claimed = if args.method == Method::Oob {
        oob_login(services, config, telemetry, &request, output)?
    } else {
        web_login(services, config, telemetry, &request, output)?
    };

    // The name that was asked for, as Python prints it, even if the API stored
    // another one.
    output.text(&success_message(
        &request.token_name,
        claimed.expire_at.as_ref(),
        claimed.downsized,
    ))?;
    let key = match config.api_key.value() {
        Some(key) => key.expose().to_owned(),
        None => claimed.token,
    };
    warn_missing_scopes(
        services,
        &login_client(services, config, telemetry, instance, &key)?,
    );
    print_default_instance_message(target, output)?;
    Ok(ExitCode::Success)
}

/// The token stored for an instance.
#[derive(Debug, PartialEq, Eq)]
enum ExistingToken {
    /// No token that the API accepts: the login goes on.
    Missing,
    /// A valid token that never expires.
    NoExpiry,
    /// A valid token that expires on this date.
    ExpiresOn(DateTime<FixedOffset>),
}

/// Returns the token stored for `instance`, if the API accepts it.
fn existing_token(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    instance: &DashboardUrl,
) -> Result<ExistingToken, Error> {
    let request = ReadRequest::default()
        .with_skip_machine_token(true)
        .with_interactive(true);
    let credential = match services.credential_store.read(instance, &request) {
        Ok(credential) => credential,
        Err(error) => match error.cause() {
            StoreCause::Malformed(_) | StoreCause::Read(_) | StoreCause::NoHome => {
                return Err(error.into());
            }
            _ => return Ok(ExistingToken::Missing),
        },
    };
    let key = match config.api_key.value() {
        Some(key) => key.expose().to_owned(),
        None => credential.token.clone(),
    };
    let client = login_client(services, config, telemetry, instance, &key)?;
    match client.send(&RetrieveMetadata) {
        // A success whose body is not the metadata still accepts the token.
        Ok(_) => {}
        Err(ClientError::Api(ApiError::Deserialize { status, .. })) if status.is_success() => {}
        Err(ClientError::Api(ApiError::Status { status, .. }))
            if status == StatusCode::UNAUTHORIZED =>
        {
            return Ok(ExistingToken::Missing);
        }
        Err(error) => {
            return Err(Error::from(Cause::from(error))
                .context(format!("Failed to check the token stored for {instance}.")));
        }
    }
    let stored = services
        .credential_store
        .list()?
        .tokens
        .into_iter()
        .find(|token| {
            token.instance == *instance
                && matches!(token.location, Location::UserOsStore | Location::UserFile)
        });
    let Some(stored) = stored else {
        return Ok(ExistingToken::NoExpiry);
    };
    if stored.location == Location::UserFile {
        // Moves a token in clear text to the OS store, as Python does when it
        // saves the file. If the OS store still refuses it, it stays in the file.
        services
            .credential_store
            .store_interactive(instance, &credential.token, &stored.info)?;
    }
    Ok(match stored.info.expire_at {
        Some(date) => ExistingToken::ExpiresOn(date.fixed_offset()),
        None => ExistingToken::NoExpiry,
    })
}

/// Prints the authorize URL on stderr, and exchanges the code that the person
/// pastes.
fn oob_login(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    request: &LoginRequest,
    output: &Output,
) -> Result<Claimed, Error> {
    let url = authorize_url(request, OOB_REDIRECT_URI);
    services.ui.info(format!(
        "Open the following URL in a browser, sign in, and paste the code shown on the page \
         below.\n  {url}"
    ));
    let code = prompt(services, output, "Authorization code")?;
    let code = code.trim();
    if code.is_empty() {
        return Err(LoginError::NoAuthorizationCode.into());
    }
    services
        .ui
        .info(format!("Authorization code: {}", mask(code)));
    claim_token(services, config, telemetry, request, code, OOB_REDIRECT_URI)
}

/// Opens the authorize URL in the browser, and exchanges the code that the
/// browser brings back to a local server.
fn web_login(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    request: &LoginRequest,
    output: &Output,
) -> Result<Claimed, Error> {
    let server = CallbackServer::bind()?;
    let redirect_uri = server.redirect_uri();
    let url = authorize_url(request, &redirect_uri);
    output.text(&format!(
        "Complete the login process at:\n  {url}.\nOpening your web browser now..."
    ))?;
    browser::open(&url);
    server.wait(&request.state, &request.target.instance, |code| {
        claim_token(services, config, telemetry, request, code, &redirect_uri)
    })
}

/// Exchanges `code` for a token, checks the token and stores it.
fn claim_token(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    request: &LoginRequest,
    code: &str,
    redirect_uri: &str,
) -> Result<Claimed, Error> {
    let instance = &request.target.instance;
    // The code can be used once: the exchange is not retried.
    let client = login_client(services, config, telemetry, instance, "")?;
    let created = match client.send(&exchange_call(request, code, redirect_uri)) {
        Ok(created) => created,
        Err(ClientError::Api(ApiError::Status { ref detail, .. })) if is_json(detail) => {
            let detail = refusal_detail(detail);
            return Err(LoginError::TokenNotCreated { detail }.into());
        }
        Err(error) => return Err(connection_error(error, instance)),
    };
    // Older self-hosted instances send the token in `key` only.
    let token = created.key;
    let downsized = created.expire_at_downsized;
    refuse_machine_token(&token)?;
    let client = login_client(services, config, telemetry, instance, &token)?;
    let details = match client.send(&RetrieveTokenDetails) {
        Ok(details) => details,
        Err(ClientError::Api(ApiError::Status { .. })) => {
            return Err(LoginError::CreatedTokenInvalid.into());
        }
        Err(error) => return Err(connection_error(error, instance)),
    };
    let expire_at = save_token(services, instance, &token, &details)?;
    Ok(Claimed {
        token,
        expire_at,
        downsized,
    })
}

/// The message of a successful OAuth login.
fn success_message(
    name: &str,
    expire_at: Option<&DateTime<FixedOffset>>,
    downsized: bool,
) -> String {
    let expiry = expire_at.map_or_else(|| "never".to_owned(), pretty_date);
    let warning = if downsized {
        " Warning: the expiration date has been adjusted to comply with your workspace's \
         setting for the maximum lifetime of personal access tokens.\n"
    } else {
        ""
    };
    format!(
        "Success! You are now authenticated.\nThe personal access token has been created and \
         stored in your ggshield config.\n\ntoken name: {name}\ntoken expiration date: \
         {expiry}\n{warning}\nYou do not need to run \"ggshield auth login\" again. Future \
         requests will automatically use the token."
    )
}

/// The scopes that a login asks for: the default ones, then the extra ones of
/// `--scopes`, separated by single spaces, without duplicates. As in Python, two
/// spaces in a row give an empty scope.
fn requested_scopes(extra: Option<&str>) -> String {
    let mut scopes: Vec<&str> = DEFAULT_SCOPES.to_vec();
    for scope in extra
        .filter(|extra| !extra.is_empty())
        .into_iter()
        .flat_map(|extra| extra.split(' '))
    {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    scopes.join(" ")
}

/// The URL of the login page of the dashboard, which redirects to `redirect_uri`.
fn authorize_url(request: &LoginRequest, redirect_uri: &str) -> String {
    let mut page = request
        .target
        .instance
        .0
        .endpoint(&request.target.login_path);
    page.extend_query(&[
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", redirect_uri),
        ("scope", &request.scope),
        ("state", &request.state),
        ("code_challenge", &request.pkce.challenge),
        ("code_challenge_method", "S256"),
        ("auth_mode", "ggshield_login"),
        ("utm_source", "cli"),
        ("utm_medium", "login"),
        ("utm_campaign", "ggshield"),
    ]);
    page.to_string()
}

/// The exchange of `code` for a token, with the name and the lifetime of the login.
fn exchange_call(request: &LoginRequest, code: &str, redirect_uri: &str) -> CreateOAuthToken {
    let mut call = CreateOAuthToken::new(code, redirect_uri, CLIENT_ID, &request.pkce.verifier);
    call.name = Some(request.token_name.clone());
    call.lifetime = request.lifetime;
    call
}

/// Whether the body of a refused exchange is JSON: if not, such as the page of a
/// proxy, the instance is not the API.
fn is_json(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body).is_ok()
}

/// The message of a refused exchange: the `detail` of its JSON body, or
/// `[no error message]`.
fn refusal_detail(body: &str) -> String {
    let value = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
    match value.get("detail") {
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => "[no error message]".to_owned(),
    }
}

/// `code` with all but its first 4 characters replaced by `*`, or all of them if
/// it has 4 or fewer.
fn mask(code: &str) -> String {
    let length = code.chars().count();
    if length <= 4 {
        return "*".repeat(length);
    }
    code.chars()
        .take(4)
        .chain(std::iter::repeat_n('*', length - 4))
        .collect()
}

/// The URL of a page of the dashboard of `instance`.
pub(super) fn dashboard_page(instance: &DashboardUrl, path: &str) -> String {
    instance.0.endpoint(path).to_string()
}

/// The URL of the page that shows `message` after a failed login.
pub(super) fn error_page(instance: &DashboardUrl, message: &str) -> String {
    let mut page = instance.0.endpoint("authentication-error");
    page.extend_query(&[("message", message)]);
    page.to_string()
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN the verifier of the example of RFC 7636
    /// WHEN its challenge is computed
    /// THEN it is the challenge of the example: base64url without padding.
    #[test]
    fn the_challenge_of_the_rfc_example() {
        assert_eq!(
            challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    /// GIVEN nothing
    /// WHEN a PKCE pair is generated
    /// THEN the verifier has 128 characters of the PKCE alphabet, and the challenge
    /// is its own.
    #[test]
    fn a_generated_verifier() {
        let pkce = Pkce::generate().expect("PKCE");

        assert_eq!(pkce.verifier.len(), VERIFIER_LENGTH);
        assert!(
            pkce.verifier
                .bytes()
                .all(|byte| VERIFIER_CHARACTERS.contains(&byte))
        );
        assert_eq!(pkce.challenge, challenge_of(&pkce.verifier));
    }

    /// GIVEN the value of `--scopes`
    /// WHEN the requested scopes are built
    /// THEN the extra scopes follow the default ones, once each, and two spaces
    /// give an empty scope as in Python.
    #[parameterized(
        none = { None, "scan honeytokens:check endpoints:send ai-discover:send" },
        empty = { Some(""), "scan honeytokens:check endpoints:send ai-discover:send" },
        extra = { Some("a b"), "scan honeytokens:check endpoints:send ai-discover:send a b" },
        double_space = { Some("a  b"), "scan honeytokens:check endpoints:send ai-discover:send a  b" },
        duplicate = { Some("scan a a"), "scan honeytokens:check endpoints:send ai-discover:send a" },
    )]
    fn the_requested_scopes(extra: Option<&str>, expected: &str) {
        assert_eq!(requested_scopes(extra), expected);
    }

    /// GIVEN a web login with a fixed challenge and port
    /// WHEN the authorize URL is built
    /// THEN it is the URL that Python prints, but for the state.
    #[test]
    fn the_authorize_url_is_python_s() {
        let target = Target {
            instance: "http://127.0.0.1:8000".parse().expect("URL"),
            cmdline_instance: None,
            login_path: "auth/login".to_owned(),
        };
        let request = LoginRequest {
            target: &target,
            token_name: "contract-test-token".to_owned(),
            lifetime: None,
            scope: requested_scopes(None),
            state: "STATE".to_owned(),
            pkce: Pkce {
                verifier: "v".to_owned(),
                challenge: "CHALLENGE".to_owned(),
            },
        };

        let url = authorize_url(&request, "http://localhost:4242");

        assert_eq!(
            url,
            "http://127.0.0.1:8000/auth/login?response_type=code&client_id=ggshield_oauth\
             &redirect_uri=http%3A%2F%2Flocalhost%3A4242\
             &scope=scan+honeytokens%3Acheck+endpoints%3Asend+ai-discover%3Asend\
             &state=STATE&code_challenge=CHALLENGE\
             &code_challenge_method=S256&auth_mode=ggshield_login&utm_source=cli\
             &utm_medium=login&utm_campaign=ggshield"
        );
    }

    /// GIVEN a login with a lifetime of 0 days
    /// WHEN the exchange is built
    /// THEN it sends the name, the lifetime and the PKCE verifier.
    #[test]
    fn the_exchange_sends_a_zero_lifetime() {
        let target = Target {
            instance: DashboardUrl::default(),
            cmdline_instance: None,
            login_path: String::new(),
        };
        let request = LoginRequest {
            target: &target,
            token_name: "my token".to_owned(),
            lifetime: Some(0),
            scope: String::new(),
            state: String::new(),
            pkce: Pkce {
                verifier: "v~".to_owned(),
                challenge: String::new(),
            },
        };

        let mut expected = CreateOAuthToken::new("c/d", OOB_REDIRECT_URI, CLIENT_ID, "v~");
        expected.name = Some("my token".to_owned());
        expected.lifetime = Some(0);

        assert_eq!(exchange_call(&request, "c/d", OOB_REDIRECT_URI), expected);
    }

    /// GIVEN the JSON body of a refused exchange
    /// WHEN its message is read
    /// THEN it is the `detail`, or a placeholder without one.
    #[parameterized(
        text = { r#"{"detail": "Invalid code"}"#, "Invalid code" },
        not_text = { r#"{"detail": ["a"]}"#, r#"["a"]"# },
        none = { "{}", "[no error message]" },
    )]
    fn the_detail_of_a_refusal(body: &str, expected: &str) {
        assert!(is_json(body));
        assert_eq!(refusal_detail(body), expected);
    }

    /// GIVEN a body that is not JSON, such as the page of a proxy
    /// WHEN it is checked
    /// THEN it is not taken for a refusal.
    #[test]
    fn a_page_is_not_a_refusal() {
        assert!(!is_json("<html>Bad gateway</html>"));
        assert!(!is_json(""));
    }

    /// GIVEN the name of a token, its expiry date, and whether it was shortened
    /// WHEN the success message is built
    /// THEN it shows the date, or `never`, and the warning when shortened.
    #[test]
    fn the_success_message() {
        let date = DateTime::parse_from_rfc3339("2099-06-15T23:30:00-05:00").expect("date");

        assert_eq!(
            success_message("n", None, false),
            "Success! You are now authenticated.\nThe personal access token has been created \
             and stored in your ggshield config.\n\ntoken name: n\ntoken expiration date: \
             never\n\nYou do not need to run \"ggshield auth login\" again. Future requests \
             will automatically use the token."
        );
        assert!(success_message("n", Some(&date), true).contains(
            "token expiration date: June 15, 2099\n Warning: the expiration date has been \
             adjusted to comply with your workspace's setting for the maximum lifetime of \
             personal access tokens.\n\nYou do not need"
        ));
    }

    /// GIVEN an authorization code
    /// WHEN it is masked
    /// THEN only its first 4 characters show, and none if it has 4 or fewer.
    #[parameterized(
        long = { "contract-test-code", "cont**************" },
        four = { "abcd", "****" },
        three = { "abc", "***" },
    )]
    fn a_masked_code(code: &str, expected: &str) {
        assert_eq!(mask(code), expected);
    }
}
