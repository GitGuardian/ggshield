//! `ggshield machine setup`: sets up every protection of ggshield on this machine
//! in one idempotent run, then registers the machine and its users on the
//! Endpoints page.

mod ai_hooks;
mod git_hooks;
mod honeytokens;
mod registration;

use anstyle::Style;
use clap::error::ErrorKind;
use clap::{Args, CommandFactory};

use crate::ai_agent::Agent;
use crate::cli::{CommandInfo, GGShield};
use crate::config::{Config, Setting, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::git_hooks::HooksScope;
use crate::machine_users::Privilege;
use crate::output::{Output, styled};
use crate::services::Services;
use crate::subcommands::machine::setup::ai_hooks::AgentReports;
use crate::telemetry::Telemetry;

/// The options of `ggshield machine setup`.
#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Do not configure the AI assistant hooks.
    #[arg(long)]
    no_ai_hooks: bool,
    /// Do not install the global git hooks.
    #[arg(long)]
    no_git_hooks: bool,
    /// Do not plant a honeytoken on this machine.
    #[arg(long)]
    no_honeytokens: bool,
    /// Accepted for compatibility. Plugins are no longer installed.
    #[arg(long)]
    no_plugins: bool,
    /// Only configure the AI hook for these assistants (repeatable).
    #[arg(
        long = "agent",
        value_enum,
        value_name = "ASSISTANT",
        conflicts_with = "exclude_agents"
    )]
    agents: Vec<Agent>,
    /// Skip these assistants when configuring the AI hook (repeatable).
    #[arg(long = "exclude-agent", value_enum, value_name = "ASSISTANT")]
    exclude_agents: Vec<Agent>,
    /// Install the git hooks for all users instead of the current user. Implied
    /// when running as root.
    #[arg(long)]
    system: bool,
}

/// Runs each step that `args` does not turn off, then registers the machine.
/// Returns `Cause::SetupStepFailures` when a step failed: each step has already
/// said why.
pub fn run(
    args: &SetupArgs,
    services: &Services,
    sources: &Sources,
    config: &Config,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    reject_instance_option(sources)?;
    let output = Output::new(None);
    let telemetry = Telemetry::new(command, config);
    let mut failed_steps = Vec::new();
    let mut agent_reports = AgentReports::new();

    if !args.no_ai_hooks {
        output.text(&step_title("AI hooks"))?;
        let step = ai_hooks::Step {
            only: &args.agents,
            exclude: &args.exclude_agents,
            services,
            config,
            telemetry: &telemetry,
            output: &output,
        };
        let outcome = step.run()?;
        agent_reports = outcome.reports;
        if !outcome.succeeded {
            failed_steps.push("AI hooks");
        }
    }
    if !args.no_git_hooks {
        output.text(&step_title("Git hooks"))?;
        let scope = if args.system || Privilege::current() == Privilege::Root {
            HooksScope::System
        } else {
            HooksScope::Global
        };
        if !git_hooks::run(sources, scope, &output, &services.ui)? {
            failed_steps.push("git hooks");
        }
    }
    if !args.no_honeytokens {
        output.text(&step_title("Honeytokens"))?;
        if !honeytokens::run(services, config, &telemetry, &output)? {
            failed_steps.push("honeytokens");
        }
    }
    let message =
        registration::register_endpoint(sources, services, config, &telemetry, &agent_reports);
    output.text(&format!("{}: {message}", step_title("Endpoints")))?;

    if failed_steps.is_empty() {
        Ok(ExitCode::Success)
    } else {
        Err(Cause::SetupStepFailures(failed_steps).into())
    }
}

/// Fails with a usage error when `--instance` is on the command line. The
/// option is global in the Rust command line, but `machine setup` has none: the
/// machine is set up for the instance of the configuration.
fn reject_instance_option(sources: &Sources) -> Result<(), Error> {
    let instance = sources.setting::<String, _>(Setting::new().option("instance"))?;
    if instance.value().is_none() {
        return Ok(());
    }
    let error = GGShield::command().error(
        ErrorKind::UnknownArgument,
        "unexpected argument '--instance' found",
    );
    Err(Cause::Usage(error).into())
}

/// Returns the title of a step, in bold.
fn step_title(title: &str) -> String {
    styled(title, Style::new().bold())
}
