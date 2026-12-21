//! `ggshield ai discover`: the AI agents of the machine and the MCP servers they
//! configure, sent to GitGuardian and summarized.

mod activity;
mod history;
mod timestamp;

use std::collections::BTreeSet;
use std::path::Path;

use anstyle::{AnsiColor, Style};
use clap::{ArgAction, ArgMatches, Args, ValueEnum};
use gg_fs::locations::{Dir, Locations};
use gitguardian_api::api::v1::agent_activity::SendAiDiscovery;
use gitguardian_api::error::ApiError;
use gitguardian_api::models::ai_discovery::AiDiscovery;
use gitguardian_api::models::ai_discovery::scope::McpScope;
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_client::Error as ClientError;
use serde::Serialize;
use serde_json::to_string_pretty;

use crate::ai_agent::{Agent, HookCommand, hook_command};
use crate::ai_discovery::cache::save_cache;
use crate::ai_discovery::discover;
use crate::cli::CommandInfo;
use crate::config::Sources;
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::output::{Output, pluralize, styled};
use crate::subcommands::ai::discover::activity::{AgentActivityReport, collect};
use crate::subcommands::ai::discover::history::{BackfillReport, backfill};
use crate::subcommands::{build_config_and_services, git};
use crate::telemetry::Telemetry;

/// The labels of the text summary.
const KEY: Style = AnsiColor::BrightWhite.on_default().bold();
/// The names of the agents.
const HEADING: Style = AnsiColor::Green.on_default();
/// The marks at the start of a line.
const LINE_START: Style = AnsiColor::Cyan.on_default();
/// The names of the servers.
const DETECTOR: Style = AnsiColor::BrightYellow.on_default().bold();
/// The line shown when no server is found.
const NO_SECRET: Style = AnsiColor::White.on_default();

/// The text in an API error that names a scope the token lacks.
const MISSING_SCOPE_MARKER: &str = "missing the following scope:";

/// The options of `ggshield ai discover`.
#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Output as JSON
    #[arg(long)]
    json: bool,
    /// Also backfill historical MCP tool calls parsed from agent transcripts.
    #[arg(long)]
    history: bool,
    /// [Experimental] Also backfill all agent activity events. Will later be merged
    /// with --history.
    #[arg(long)]
    activity: bool,
    /// Print help
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
}

/// Runs `ggshield ai discover` and returns its exit code.
pub fn run(
    args: DiscoverArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(run_command(&args, matches, &command))
}

/// Discovers the agents and their MCP servers, sends the discovery to
/// GitGuardian, then the history and the activity when asked, and prints the
/// summary. A discovery that cannot be sent is still summarized: the command
/// fails only when its configuration cannot be loaded or its output written.
fn run_command(
    args: &DiscoverArgs,
    matches: ArgMatches,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let sources = Sources::load(matches)?;
    let (config, services) = build_config_and_services(&sources)?;
    let git = git(&sources)?;
    let home = Locations::current().dir(Dir::Home)?;
    let mut discovery = discover(&home, &git);

    let telemetry = Telemetry::new(command, &config);
    let mut history = BackfillReport::default();
    let mut activity = None;
    // A machine token is used only if it grants `ai-discover:send`, else the
    // token of the user.
    let client = services
        .api_client(&config, &telemetry)
        .scopes(&[ApiTokenScope::AiDiscoverSend])
        .build();
    let upload = match client {
        Err(error) => client_failure(&error),
        Ok(client) => match client.send(&SendAiDiscovery::new(discovery.clone())) {
            Err(error) => format!("failed: {}", api_failure(error)),
            Ok(answer) => {
                // The answer holds the names that GitGuardian gives the servers.
                discovery = answer;
                save_cache(&discovery);
                if args.history {
                    history = backfill(&client, &home, &discovery);
                }
                if args.activity {
                    activity = Some(collect(&client, &home, &discovery.user));
                }
                "sent".to_owned()
            }
        },
    };

    let summary = Summary::new(&discovery, &home, history, activity, upload);
    let output = Output::new(None);
    if args.json {
        let text = to_string_pretty(&summary).map_err(|_| Error::from(Cause::Internal))?;
        output.text(&text)?;
    } else {
        output.text(&summary.text())?;
    }
    Ok(ExitCode::Success)
}

/// The upload state when no client could be built: skipped without a token,
/// failed otherwise.
fn client_failure(error: &Error) -> String {
    match error.cause() {
        Cause::MissingApiKey => "skipped: A GitGuardian API key is needed to use ggshield. \
                                 Authenticate with `ggshield auth login` to enable it."
            .to_owned(),
        Cause::AuthenticationExpired(instance) => format!(
            "failed: Instance '{instance}' authentication expired, please authenticate again \
             (ggshield auth login)."
        ),
        _ => format!("failed: {}", error.summary()),
    }
}

/// Why a request failed: the detail of an error answer of the API, where a
/// missing scope comes with how to grant it, else the error.
fn api_failure(error: ClientError) -> String {
    let reason = match &error {
        ClientError::Api(api_error @ ApiError::Status { .. }) => {
            api_error.detail().unwrap_or_default().into_owned()
        }
        _ => Error::from(error).summary(),
    };
    match reason.split_once(MISSING_SCOPE_MARKER) {
        Some((_, scope)) => {
            let scope = scope.trim();
            format!(
                "this command requires the {scope} scope. Run ggshield auth login --scopes \
                 \"{scope}\" to grant it."
            )
        }
        None => reason,
    }
}

/// What `ai discover` shows: the agents, the servers, what the history and the
/// activity sent, and the upload state. Its JSON form is the `--json` output.
#[derive(Serialize)]
struct Summary {
    agents: Vec<AgentSummary>,
    servers: Vec<ServerSummary>,
    history: BackfillReport,
    #[serde(rename = "agent_activity", skip_serializing_if = "Option::is_none")]
    activity: Option<AgentActivityReport>,
    upload: String,
}

#[derive(Serialize)]
struct AgentSummary {
    name: &'static str,
    hooks_installed: bool,
    /// `disabled` when a setting turns all hooks off, else the state of the
    /// hook in its settings file.
    hook_status: String,
}

#[derive(Serialize)]
struct ServerSummary {
    name: String,
    installed_globally: bool,
    projects: Vec<String>,
    agents: Vec<&'static str>,
}

impl Summary {
    /// The summary of `discovery`, sorted by name. A server is shown by its
    /// display name, else by the name of its first configuration. It is
    /// installed globally when one of its configurations belongs to the user.
    fn new(
        discovery: &AiDiscovery,
        home: &Path,
        history: BackfillReport,
        activity: Option<AgentActivityReport>,
        upload: String,
    ) -> Self {
        let command = hook_command().ok();
        let mut agents: Vec<AgentSummary> = discovery
            .agents
            .iter()
            .filter_map(|info| {
                let agent = Agent::from_str(&info.name, false).ok()?;
                Some(AgentSummary {
                    name: agent.display_name(),
                    hooks_installed: info.hooks_installed,
                    hook_status: hook_status(agent, home, command.as_ref()),
                })
            })
            .collect();
        agents.sort_by_key(|agent| agent.name);

        let mut servers = Vec::new();
        for server in &discovery.servers {
            let Some(first) = server.configurations.first() else {
                continue;
            };
            let mut projects = BTreeSet::new();
            let mut server_agents = BTreeSet::new();
            let mut installed_globally = false;
            for configuration in &server.configurations {
                if let Ok(agent) = Agent::from_str(&configuration.agent, false) {
                    server_agents.insert(agent.display_name());
                }
                if configuration.scope == McpScope::User {
                    installed_globally = true;
                } else if let Some(project) =
                    configuration.project.as_ref().filter(|p| !p.is_empty())
                {
                    projects.insert(project.clone());
                }
            }
            servers.push(ServerSummary {
                name: server
                    .display_name
                    .as_deref()
                    .filter(|name| !name.is_empty())
                    .unwrap_or(&first.name)
                    .to_owned(),
                installed_globally,
                projects: projects.into_iter().collect(),
                agents: server_agents.into_iter().collect(),
            });
        }
        servers.sort_by(|left, right| left.name.cmp(&right.name));

        Self {
            agents,
            servers,
            history,
            activity,
            upload,
        }
    }

    fn text(&self) -> String {
        let mut lines = Vec::new();
        let count = self.agents.len();
        let agents = if count == 0 {
            "none".to_owned()
        } else {
            format!("{count} {}", pluralize(count, "agent", "agents"))
        };
        lines.push(format!("\n{} {agents}", styled("Agents discovered:", KEY)));
        for agent in &self.agents {
            let mark = match agent.hook_status.as_str() {
                "configured" => "✓",
                "partial" => "!",
                _ => "✗",
            };
            lines.push(format!(
                "  {mark} {}  hook {}",
                styled(agent.name, HEADING),
                agent.hook_status
            ));
        }
        // `machine doctor` checks two Junie events only, so it calls a partial
        // Junie install configured.
        let partial_junie = |agent: &AgentSummary| {
            agent.name == Agent::Junie.display_name() && agent.hook_status == "partial"
        };
        if self.agents.iter().any(partial_junie) {
            lines.push(
                "  Run `ggshield machine setup` to add the hooks Junie is missing.".to_owned(),
            );
        }
        if self
            .agents
            .iter()
            .any(|agent| agent.hook_status != "configured" && !partial_junie(agent))
        {
            lines.push("  Run `ggshield machine doctor` for details.".to_owned());
        }

        if self.servers.is_empty() {
            lines.push(styled("No MCP servers discovered", NO_SECRET));
        } else {
            let count = self.servers.len();
            lines.push(format!(
                "{} {count} {}\n",
                styled("MCP servers found:", KEY),
                pluralize(count, "server", "servers")
            ));
            for server in &self.servers {
                lines.extend(server.lines());
            }
            lines.push(String::new());
        }

        if self.history.parsed > 0 {
            lines.push(styled("Backfilling MCP usage history…", KEY));
            lines.push(format!(
                "  • Parsed {} events",
                with_thousands_separators(self.history.parsed)
            ));
            lines.push(format!(
                "  • Recorded {} events ({} skipped)",
                with_thousands_separators(self.history.ingested),
                with_thousands_separators(self.history.skipped)
            ));
        }
        if let Some(activity) = self
            .activity
            .filter(|activity| activity.parsed > 0 || activity.failed_batches > 0)
        {
            lines.push(styled("Collecting agent activity…", KEY));
            lines.push(format!(
                "  • Parsed {} activity events",
                with_thousands_separators(activity.parsed)
            ));
            lines.push(format!(
                "  • Recorded {} activity events ",
                with_thousands_separators(activity.ingested)
            ));
            if activity.failed_batches > 0 {
                lines.push(format!(
                    "  • {} {}",
                    styled("Failed batches:", LINE_START),
                    with_thousands_separators(activity.failed_batches)
                ));
            }
            if activity.dropped > 0 {
                lines.push(format!(
                    "  • {} {}",
                    styled("Dropped (unscannable):", LINE_START),
                    with_thousands_separators(activity.dropped)
                ));
            }
        }
        lines.push(format!(
            "{} {}",
            styled("Upload to GitGuardian:", KEY),
            self.upload
        ));
        lines.join("\n")
    }
}

impl ServerSummary {
    /// The lines of the server in the text summary: its name and agents, its
    /// scope, and its projects.
    fn lines(&self) -> Vec<String> {
        let agents: Vec<String> = self
            .agents
            .iter()
            .map(|agent| styled(agent, HEADING))
            .collect();
        let mut lines = vec![format!(
            "{} {} ({})",
            styled(">", LINE_START),
            styled(&self.name, DETECTOR),
            agents.join(", ")
        )];
        let scope = if self.installed_globally {
            "user"
        } else {
            "project"
        };
        lines.push(format!("   {} {scope}", styled("Scope:", KEY)));
        if !self.projects.is_empty() {
            lines.push(format!("   {}", styled("Projects:", KEY)));
            for (index, project) in self.projects.iter().enumerate() {
                let connector = if index + 1 == self.projects.len() {
                    "└─"
                } else {
                    "├─"
                };
                lines.push(format!("   {connector} {project}"));
            }
        }
        lines
    }
}

/// The hook status that the summary shows for `agent`.
fn hook_status(agent: Agent, home: &Path, command: Option<&HookCommand>) -> String {
    if agent.hooks_disabled_reason(home, None).is_some() {
        return "disabled".to_owned();
    }
    agent.hook_file_status(home, command).state.to_string()
}

/// `count` with a comma between each group of three digits.
fn with_thousands_separators(count: u64) -> String {
    let digits = count.to_string();
    let mut grouped = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

#[cfg(test)]
mod tests {
    use gitguardian_api::http::StatusCode;
    use yare::parameterized;

    use super::*;

    /// GIVEN discovered agents with hooks in several states
    /// WHEN the summary is written as text
    /// THEN a partial Junie install points to `machine setup`, and any other
    /// hook that is not configured points to `machine doctor`.
    #[parameterized(
        partial_junie = { &[(Agent::Junie, "partial")], true, false },
        junie_not_configured = { &[(Agent::Junie, "not configured")], false, true },
        partial_other = { &[(Agent::Codex, "partial")], false, true },
        both = { &[(Agent::Junie, "partial"), (Agent::Codex, "partial")], true, true },
        all_configured = { &[(Agent::Junie, "configured")], false, false },
    )]
    fn a_partial_junie_install_points_to_machine_setup(
        agents: &[(Agent, &str)],
        setup: bool,
        doctor: bool,
    ) {
        let summary = Summary {
            agents: agents
                .iter()
                .map(|(agent, status)| AgentSummary {
                    name: agent.display_name(),
                    hooks_installed: true,
                    hook_status: (*status).to_owned(),
                })
                .collect(),
            servers: Vec::new(),
            history: BackfillReport::default(),
            activity: None,
            upload: String::new(),
        };

        let text = summary.text();

        assert_eq!(text.contains("`ggshield machine setup`"), setup, "{text}");
        assert_eq!(text.contains("`ggshield machine doctor`"), doctor, "{text}");
    }

    /// GIVEN counts of several sizes
    /// WHEN they are written with thousands separators
    /// THEN a comma separates each group of three digits.
    #[parameterized(
        small = { 7, "7" },
        thousand = { 1000, "1,000" },
        million = { 1234567, "1,234,567" },
    )]
    fn writes_thousands_separators(count: u64, expected: &str) {
        assert_eq!(with_thousands_separators(count), expected);
    }

    /// GIVEN error details of the API, one naming a missing scope
    /// WHEN the reason of the failure is written
    /// THEN the missing scope comes with how to grant it.
    #[parameterized(
        scope = {
            "Token is missing the following scope: ai-discover:send",
            "this command requires the ai-discover:send scope. Run ggshield auth login --scopes \"ai-discover:send\" to grant it.",
        },
        other = { "Invalid discovery payload.", "Invalid discovery payload." },
    )]
    fn writes_the_reason_of_an_api_failure(detail: &str, expected: &str) {
        let error = ClientError::Api(ApiError::Status {
            status: StatusCode::BAD_REQUEST,
            detail: format!(r#"{{"detail": "{detail}"}}"#),
        });

        assert_eq!(api_failure(error), expected);
    }
}
