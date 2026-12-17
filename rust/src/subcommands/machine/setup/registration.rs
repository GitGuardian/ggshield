//! The last step of `machine setup`: registers this machine and its users on the
//! Endpoints page of GitGuardian, before any scan, with the AI agents whose hook
//! the setup configured for each user.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use gitguardian_api::api::v1::endpoint_registration::{
    EndpointAgent, EndpointUser, RegisterEndpoint,
};
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_client::Error as ClientError;
use gitguardian_client::ureq::Client;

use crate::config::{Config, Sources};
use crate::machine_users::resolve_targets;
use crate::services::Services;
use crate::subcommands::machine::setup::ai_hooks::{AgentReport, AgentReports};
use crate::telemetry::{RegistrationOptOut, Telemetry, registration_opt_out};

/// How long the registration may take. It then gives up, so that it never holds
/// the setup back.
const REGISTRATION_BUDGET: Duration = Duration::from_secs(5);

/// The longest hook command sent. A longer command is sent as `null`.
const MAX_HOOKS_COMMAND_LENGTH: usize = 1024;

/// The message when the registration failed for a reason the person cannot act on.
const FAILED: &str = "warning: endpoint registration failed";

/// The message when the registration took longer than its budget.
const TIMED_OUT: &str = "warning: endpoint registration timed out";

/// Registers this machine and its users, each with its agents in `reports`, and
/// returns the message that says how it went. The registration takes at most
/// five seconds and never fails the setup. It is skipped when a setting turns it
/// off, and on CI.
pub fn register_endpoint(
    sources: &Sources,
    services: &Services,
    config: &Config,
    telemetry: &Telemetry,
    reports: &AgentReports,
) -> String {
    match registration_opt_out(sources) {
        Ok(RegistrationOptOut::DisabledBy(name)) => {
            return format!("skipped (disabled by {name})");
        }
        Ok(RegistrationOptOut::Ci) => return "skipped (CI)".to_owned(),
        Ok(RegistrationOptOut::None) => {}
        Err(_) => return FAILED.to_owned(),
    }
    let deadline = Instant::now() + REGISTRATION_BUDGET;
    let Ok(client) = services
        .api_client(config, telemetry)
        .without_retries()
        .without_redirects()
        .build()
    else {
        return FAILED.to_owned();
    };
    let reports = reports.clone();
    let (sender, receiver) = mpsc::sync_channel(1);
    // The thread is left running past the budget: the process ends without it.
    thread::spawn(move || {
        let _ = sender.send(register(&client, &reports, deadline));
    });
    let remaining = deadline.saturating_duration_since(Instant::now());
    receiver
        .recv_timeout(remaining)
        .unwrap_or_else(|_| TIMED_OUT.to_owned())
}

/// Sends the registration of the users of the machine, in batches, and returns
/// the message that says how it went.
fn register(client: &Client, reports: &AgentReports, deadline: Instant) -> String {
    let Ok(targets) = resolve_targets(None, None) else {
        return FAILED.to_owned();
    };
    let Some(first) = targets.first() else {
        return "warning: no users available for endpoint registration".to_owned();
    };
    let machine = first.machine_info();
    if Instant::now() >= deadline {
        return TIMED_OUT.to_owned();
    }
    let users: Vec<EndpointUser> = targets
        .iter()
        .map(|target| endpoint_user(&target.username, reports))
        .collect();
    for batch in RegisterEndpoint::batches(machine.machine_id, machine.hostname, &users) {
        match client.send(&batch) {
            Ok(()) => {}
            Err(ClientError::Api(ApiError::Status {
                status: StatusCode::NOT_FOUND,
                ..
            })) => return "not available on this workspace (404)".to_owned(),
            Err(ClientError::Api(ApiError::Status { status, .. })) => {
                return format!("{FAILED} (HTTP {})", status.as_u16());
            }
            Err(ClientError::Ureq(ureq::Error::Timeout(_))) => return TIMED_OUT.to_owned(),
            Err(_) => return FAILED.to_owned(),
        }
        if Instant::now() >= deadline {
            return TIMED_OUT.to_owned();
        }
    }
    format!("registered {} user(s)", targets.len())
}

/// Returns the user `username`, with its agents if the setup configured any.
fn endpoint_user(username: &str, reports: &AgentReports) -> EndpointUser {
    let user = EndpointUser::new(username);
    match reports.get(username) {
        Some(agents) if !agents.is_empty() => {
            user.with_agents(agents.iter().map(endpoint_agent).collect())
        }
        _ => user,
    }
}

/// Returns the agent of `report`. A hook command that is too long, or that holds
/// a NUL character, is sent as `null`.
fn endpoint_agent(report: &AgentReport) -> EndpointAgent {
    let command = report.hook.hooks_command.clone().filter(|command| {
        command.chars().count() <= MAX_HOOKS_COMMAND_LENGTH && !command.contains('\0')
    });
    EndpointAgent::new(report.agent.name(), report.hook.hooks_installed, command)
}
