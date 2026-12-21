//! The checks of the token: it reaches GitGuardian, and it has the scopes that
//! the protections need.

use gitguardian_api::api::v1::health::CheckHealth;
use gitguardian_api::http::StatusCode;
use gitguardian_api::versions::WithVersions;

use crate::config::Config;
use crate::services::Services;
use crate::subcommands::machine::doctor::{Check, Outcome};
use crate::subcommands::token_status::{CurrentTokenIfReadable, Health};
use crate::telemetry::Telemetry;

/// The fix of a token that does not reach GitGuardian.
const LOGIN_FIX: &str = "authenticate with `ggshield auth login`";

/// The scope of `ggshield secret scan`, which the AI and git hooks run.
const SCAN_SCOPE: &str = "scan";
/// The scope that plants honeytokens. A personal access token gets it with the
/// Manager role only.
const HONEYTOKEN_SCOPE: &str = "honeytokens:write";
/// The scope that uploads the discovery of `ai discover`.
const AI_DISCOVER_SCOPE: &str = "ai-discover:send";

/// The check of the token, and the scopes that it read.
pub struct Authentication {
    pub check: Check,
    /// The scopes of the token, `None` when the API does not give them.
    pub scopes: Option<Vec<String>>,
}

/// Checks that the token of the user reaches GitGuardian, with
/// `GET /v1/health`, and reads its scopes with `GET /v1/api_tokens/self`. A
/// token that GitGuardian rejects is a failed check, not an error.
pub fn check_authentication(
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
) -> Authentication {
    let failed = |detail: String| Authentication {
        check: Check::new("Authentication", Outcome::Failed, &detail).with_fix(LOGIN_FIX),
        scopes: None,
    };
    let token = match services.read_user_token(config) {
        Ok(credential) => credential.token,
        Err(error) => return failed(error.to_string()),
    };
    let client = match services.api_client(config, telemetry).token(&token).build() {
        Ok(client) => client,
        Err(error) => return failed(error.to_string()),
    };
    let health = match client.send(&WithVersions(CheckHealth)) {
        Ok((answer, versions)) => Health::new(answer, versions),
        Err(error) => return failed(error.to_string()),
    };
    if health.status != StatusCode::OK {
        return failed(health.detail);
    }
    let scopes = client
        .send(&CurrentTokenIfReadable)
        .ok()
        .flatten()
        .map(|token| token.scopes);
    Authentication {
        check: Check::new(
            "Authentication",
            Outcome::Passed,
            "token reaches GitGuardian",
        ),
        scopes,
    }
}

/// Checks that `scopes`, the scopes of the token, hold those that the
/// protections need. Unknown scopes are one failed check.
pub fn check_scopes(scopes: Option<&[String]>) -> Vec<Check> {
    let Some(scopes) = scopes else {
        return vec![
            Check::new(
                "Token scopes",
                Outcome::Failed,
                "could not read the token's scopes",
            )
            .with_fix("check the token is valid (`ggshield api-status`)"),
        ];
    };
    let has = |scope: &str| scopes.iter().any(|granted| granted == scope);
    vec![
        Check::new(
            &format!("Scope `{SCAN_SCOPE}`"),
            has(SCAN_SCOPE).into(),
            "required by the AI and git hooks",
        )
        .with_fix(&scope_fix(SCAN_SCOPE, "")),
        Check::new(
            &format!("Scope `{HONEYTOKEN_SCOPE}`"),
            has(HONEYTOKEN_SCOPE).into(),
            "honeytoken protection: needs the honeytoken product, and the Manager role for a \
             personal access token",
        )
        .with_fix(&format!(
            "on a workspace with the honeytoken product, as a Manager: {}",
            scope_fix(HONEYTOKEN_SCOPE, &format!(" --scopes {HONEYTOKEN_SCOPE}"))
        )),
        Check::new(
            &format!("Scope `{AI_DISCOVER_SCOPE}`"),
            has(AI_DISCOVER_SCOPE).into(),
            "AI agent discovery upload: available on every plan",
        )
        .with_fix(&scope_fix(AI_DISCOVER_SCOPE, "")),
    ]
}

/// The fix of a missing `scope`, with `login_args` added to `ggshield auth login`.
fn scope_fix(scope: &str, login_args: &str) -> String {
    format!(
        "use a token that has the `{scope}` scope (run `ggshield auth logout` then \
         `ggshield auth login{login_args}`, or create a service-account token)"
    )
}
