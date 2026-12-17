//! `ggshield quota`: the remaining quota of API calls of the workspace.

use anstyle::{AnsiColor, Style};
use clap::{ArgAction, ArgMatches, Args};
use gitguardian_api::api::v1::quota::RetrieveQuotas;
use gitguardian_api::error::ApiError;
use gitguardian_api::models::quota::Quota;
use gitguardian_client::Error as ClientError;
use serde_json::json;

use crate::cli::{CommandInfo, InstanceArgs};
use crate::config::Sources;
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::{Format, FormatArgs, Output, styled};
use crate::subcommands::build_config_and_services;
use crate::telemetry::Telemetry;

/// The options of `ggshield quota`: the output format.
#[derive(Debug, Args)]
pub struct QuotaArgs {
    #[command(flatten)]
    instance: InstanceArgs,
    #[command(flatten)]
    format: FormatArgs,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs `ggshield quota` and returns its exit code.
pub fn run(
    args: QuotaArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(run_command(&args, matches, &command))
}

/// Shows the quota of the workspace. The token is `GITGUARDIAN_API_KEY` or the token
/// of the user.
fn run_command(
    args: &QuotaArgs,
    matches: ArgMatches,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(&Sources::load(matches)?)?;
    let token = services.read_user_token(&config)?.token;
    let telemetry = Telemetry::new(command, &config);
    let client = services
        .api_client(&config, &telemetry)
        .token(&token)
        .build()?;

    let output = Output::new(None);
    let format = args.format.format();
    let answer = client.send(&RetrieveQuotas).map_err(|error| match error {
        ClientError::Api(ApiError::Deserialize { status, body, .. }) => {
            let detail = String::from_utf8_lossy(&body).into_owned();
            ClientError::Api(ApiError::Status { status, detail })
        }
        error => error,
    });
    let quota = match answer {
        Ok(overview) => overview.content,
        Err(ClientError::Api(error @ ApiError::Status { status, .. })) => {
            let detail = error.detail().unwrap_or_default().into_owned();
            if format == Format::Json {
                output.json(&json!({"detail": detail, "status_code": status.as_u16()}))?;
            }
            let error = ClientError::Api(ApiError::Status { status, detail });
            return Err(Cause::ApiClient(error).into());
        }
        Err(error) => return Err(error.into()),
    };

    match format {
        Format::Json => output.json(&quota)?,
        Format::Text => output.text(&text_output(&quota))?,
    }
    Ok(ExitCode::Success)
}

fn text_output(quota: &Quota) -> String {
    let remaining = styled(
        &quota.remaining.to_string(),
        remaining_style(quota.remaining, quota.limit),
    );
    format!(
        "Quota available: {remaining}\n\
         Quota used in the last 30 days: {}\n\
         Total Quota of the workspace: {}\n",
        quota.count, quota.limit
    )
}

/// Returns the colour of the remaining quota: red below a quarter of the limit,
/// yellow below three quarters, green above, and white without a limit.
fn remaining_style(remaining: i64, limit: u32) -> Style {
    let color = if limit == 0 {
        AnsiColor::White
    } else {
        let available_share = remaining as f64 / f64::from(limit);
        if available_share < 0.25 {
            AnsiColor::Red
        } else if available_share < 0.75 {
            AnsiColor::Yellow
        } else {
            AnsiColor::Green
        }
    };
    color.on_default()
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN the remaining quota and the limit
    /// WHEN the colour of the remaining quota is chosen
    /// THEN it follows the share of the limit that remains, and is white without a
    /// limit.
    #[parameterized(
        no_limit = { 10, 0, AnsiColor::White },
        negative = { -5, 100, AnsiColor::Red },
        under_a_quarter = { 24, 100, AnsiColor::Red },
        a_quarter = { 25, 100, AnsiColor::Yellow },
        under_three_quarters = { 74, 100, AnsiColor::Yellow },
        three_quarters = { 75, 100, AnsiColor::Green },
        over_the_limit = { 150, 100, AnsiColor::Green },
    )]
    fn the_remaining_quota_is_coloured_by_its_share(
        remaining: i64,
        limit: u32,
        expected: AnsiColor,
    ) {
        assert_eq!(remaining_style(remaining, limit), expected.on_default());
    }
}
