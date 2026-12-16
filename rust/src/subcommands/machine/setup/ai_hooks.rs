//! The AI hooks step of `machine setup`: the ggshield hook in the settings of each
//! selected AI coding assistant.

use std::collections::HashMap;
use std::io::{IsTerminal, stdout};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use gg_fs::locations::{Dir, Locations};
use gg_machine_info::User;
use gitguardian_api::api::v1::health::CheckHealth;
use serde::{Deserialize, Serialize};
use wait_timeout::ChildExt;

use crate::ai_agent::{Agent, HookCommand, InstalledHook, hook_command, mark_configured};
use crate::config::Config;
use crate::dispatch::WARM_NOTIFIER_ARGS;
use crate::error::{Cause, Error};
use crate::machine_users::{Privilege, resolve_targets};
use crate::output::{Output, pluralize, styled_path};
use crate::services::Services;
use crate::telemetry::Telemetry;
use crate::ui::Ui;
#[cfg(unix)]
use crate::utils::run_as_user::run_as_user;

/// How long the warm-up notification may take before setup goes on.
const WARM_NOTIFIER_TIMEOUT: Duration = Duration::from_secs(15);

/// The agents whose hook the step configured, with the hook read back from their
/// settings, by user name. Endpoint registration sends them.
pub type AgentReports = HashMap<String, Vec<AgentReport>>;

/// The hook of one agent, as read back after the install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReport {
    pub agent: Agent,
    pub hook: InstalledHook,
}

/// What `install_all_agent_hooks` did for one user.
#[derive(Debug, Default, Serialize, Deserialize)]
struct SetupSummary {
    /// The number of agents whose hook is configured.
    configured: usize,
    /// The hook of each configured agent.
    agents: Vec<AgentReport>,
}

/// What the AI hooks step did.
pub struct StepOutcome {
    /// Whether the step succeeded.
    pub succeeded: bool,
    /// The agents configured for each user.
    pub reports: AgentReports,
}

/// The AI hooks step, with the agents that `--agent` and `--exclude-agent` select.
pub struct Step<'a> {
    pub only: &'a [Agent],
    pub exclude: &'a [Agent],
    pub services: &'a Services,
    pub config: &'a Config,
    pub telemetry: &'a Telemetry,
    pub output: &'a Output,
}

impl Step<'_> {
    /// Configures the hook of the selected agents. As root, configures them in
    /// the home of each user, as that user. The error is a settings file that
    /// cannot be used, which stops the setup.
    pub fn run(&self) -> Result<StepOutcome, Error> {
        let command = hook_command().map_err(|error| Cause::Failed(Box::new(error)))?;
        if Privilege::current() == Privilege::Root {
            return Ok(self.run_for_each_user(&command));
        }
        let home = Locations::current().dir(Dir::Home)?;
        let summary = install_all_agent_hooks(
            &home,
            self.only,
            self.exclude,
            &command,
            self.output,
            &self.services.ui,
        )?;
        if summary.configured > 0 {
            self.check_authentication();
            warm_notifier(&command);
        }
        let reports = AgentReports::from([(User::current_name(), summary.agents)]);
        Ok(StepOutcome {
            succeeded: true,
            reports,
        })
    }

    /// Configures the hook of the selected agents for each user of the machine,
    /// in a process running as that user, since agents keep their settings per
    /// user. An agent with managed settings first gets the hook there, once for
    /// every user: the install of each user then removes their own copy, and
    /// keeps it if that write failed. The check of the authentication is left
    /// out: it would check the credentials of root. The step succeeds if every
    /// user and every managed install does.
    fn run_for_each_user(&self, command: &HookCommand) -> StepOutcome {
        let mut reports = AgentReports::new();
        let ui = &self.services.ui;
        let targets = match resolve_targets(None, None) {
            Ok(targets) => targets,
            Err(error) => {
                ui.warning(format_args!(
                    "  could not list the users of this machine: {error}"
                ));
                return StepOutcome {
                    succeeded: false,
                    reports,
                };
            }
        };
        let mut succeeded = true;
        for agent in Agent::ALL {
            let Some(path) = agent.managed_settings_path() else {
                continue;
            };
            let wanted = if self.only.is_empty() {
                // Root only checks for the folder: its contents are read as each user.
                !self.exclude.contains(&agent)
                    && targets
                        .iter()
                        .any(|target| agent.has_config_folder(&target.home))
            } else {
                self.only.contains(&agent)
            };
            if wanted && !install_managed_hooks(agent, &path, command, self.output, ui) {
                succeeded = false;
            }
        }
        for target in targets {
            if self
                .output
                .text(&format!(
                    "  {} ({})",
                    target.username,
                    target.home.display()
                ))
                .is_err()
            {
                return StepOutcome {
                    succeeded: false,
                    reports,
                };
            }
            let (only, exclude) = match target.uid {
                // Root only gets the named agents that it already has.
                Some(0) if !self.only.is_empty() => {
                    let exclude = Agent::ALL
                        .into_iter()
                        .filter(|agent| !self.only.contains(agent))
                        .collect();
                    (Vec::new(), exclude)
                }
                _ => (self.only.to_vec(), self.exclude.to_vec()),
            };
            let install = || {
                install_all_agent_hooks(&target.home, &only, &exclude, command, self.output, ui)
                    .map_err(|error| error.to_string())
            };
            let result = match target.uid {
                #[cfg(unix)]
                Some(uid) => {
                    run_as_user(uid, &target.home, install).map_err(|error| error.to_string())
                }
                _ => install(),
            };
            match result {
                Ok(summary) => {
                    reports.insert(target.username, summary.agents);
                }
                Err(error) => {
                    ui.warning(format_args!(
                        "  could not configure AI hooks for {}: {error}",
                        target.username
                    ));
                    succeeded = false;
                }
            }
        }
        StepOutcome { succeeded, reports }
    }

    /// Checks that the configured hook can authenticate to GitGuardian, when a
    /// person runs the setup in a terminal: the hook runs where no one sees an
    /// authentication failure, and the credential store of the system may ask for
    /// access now, while the person can answer.
    fn check_authentication(&self) {
        if !stdout().is_terminal() {
            return;
        }
        let check = self
            .services
            .api_client(self.config, self.telemetry)
            .build()
            .and_then(|client| client.send(&CheckHealth).map_err(Error::from));
        match check {
            Ok(_) => {
                let _ = self.output.text(
                    "ggshield can authenticate with GitGuardian. Run `ggshield machine doctor \
                     --verify <agent>` to prove an agent runs it.",
                );
            }
            Err(error) => self.services.ui.warning(format_args!(
                "The hook is configured but ggshield cannot authenticate with GitGuardian: \
                 {error}\nThe hook will NOT scan anything until this is fixed. Run 'ggshield \
                 auth login' to authenticate, then 'ggshield api-status' to check."
            )),
        }
    }
}

/// Installs the ggshield hook for the selected agents in the home `home`, and
/// prints what each install did. Without `only`, the agents are those present
/// in `home`, less `exclude`. The error is a settings file that cannot be used.
fn install_all_agent_hooks(
    home: &Path,
    only: &[Agent],
    exclude: &[Agent],
    command: &HookCommand,
    output: &Output,
    ui: &Ui,
) -> Result<SetupSummary, Error> {
    let agents = select_agents(home, only, exclude);
    if agents.is_empty() {
        let message = if exclude.iter().any(|agent| agent.is_present(home)) {
            "No AI coding assistants to configure: every one detected on this machine is \
             excluded by --exclude-agent."
                .to_owned()
        } else {
            let mut names: Vec<&str> = Agent::ALL.iter().map(|agent| agent.name()).collect();
            names.sort_unstable();
            format!(
                "No AI coding assistants detected on this machine. Use --agent <assistant> to \
                 configure one explicitly ({}).",
                names.join(", ")
            )
        };
        output.text(&message)?;
        return Ok(SetupSummary::default());
    }
    let names: Vec<&str> = agents.iter().map(|agent| agent.display_name()).collect();
    output.text(&format!(
        "Configuring ggshield AI hooks for {} {}: {}",
        agents.len(),
        pluralize(agents.len(), "assistant", "assistants"),
        names.join(", ")
    ))?;
    let mut summary = SetupSummary::default();
    for agent in agents {
        install_agent_hooks(home, agent, command, output, ui)?;
        summary.configured += 1;
        summary.agents.push(AgentReport {
            agent,
            hook: agent.installed_hook(home, command),
        });
    }
    Ok(summary)
}

/// Returns the agents to configure. The agents of `only` are configured even if
/// they are not present, since the person named them.
fn select_agents(home: &Path, only: &[Agent], exclude: &[Agent]) -> Vec<Agent> {
    if !only.is_empty() {
        return only.to_vec();
    }
    Agent::ALL
        .into_iter()
        .filter(|agent| agent.is_present(home) && !exclude.contains(agent))
        .collect()
}

/// Installs the hook of `agent` in the managed settings file at `path`, for
/// every user, and prints what the install did. Returns whether it succeeded:
/// a failure is a warning.
fn install_managed_hooks(
    agent: Agent,
    path: &Path,
    command: &HookCommand,
    output: &Output,
    ui: &Ui,
) -> bool {
    let name = agent.display_name();
    if let Err(error) = agent.install_managed_hooks(path, command) {
        ui.warning(format_args!(
            "  could not write the managed {name} hook: {}",
            error
        ));
        return false;
    }
    let message = format!(
        "  {name} hooks managed machine-wide in {}",
        styled_path(path)
    );
    if output.text(&message).is_err() {
        return false;
    }
    if let Some(warning) = agent.managed_hooks_warning() {
        ui.warning(format_args!("  {warning}"));
    }
    true
}

/// Installs the hook of `agent` and prints what the install did. A hook slot that
/// another command holds is a warning, not a failure. When the managed settings
/// of the agent hold a working hook, and the agent reads them, the hook of the
/// user is removed instead: the agent would run both.
fn install_agent_hooks(
    home: &Path,
    agent: Agent,
    command: &HookCommand,
    output: &Output,
    ui: &Ui,
) -> Result<(), Error> {
    if let Some(path) = agent.managed_hook_path(command)
        && agent.managed_hooks_warning().is_none()
    {
        return use_managed_hooks(home, agent, &path, output, ui);
    }
    let outcome = agent.install_global_hooks(home, command)?;
    let stats = &outcome.stats;
    let path = outcome.settings_path.display().to_string();
    let styled_path = styled_path(&outcome.settings_path);
    let name = agent.display_name();
    if !stats.foreign.is_empty() {
        ui.warning(format_args!(
            "Another command holds the {name} hook slot for {} in {path}: ggshield left it in \
             place. Remove it, then run this command again.",
            stats.foreign.join(", ")
        ));
    } else if stats.added == 0 && stats.already_present > 0 {
        output.text(&format!("{name} hooks already installed in {styled_path}"))?;
    } else if stats.added > 0 && stats.already_present > 0 {
        output.text(&format!("{name} hooks updated in {styled_path}"))?;
    } else {
        output.text(&format!("{name} hooks successfully added in {styled_path}"))?;
    }
    if let Some(warning) = agent.post_install_warning() {
        ui.warning(warning);
    }
    Ok(())
}

/// Leaves the hook of `agent` to its managed settings file at `managed`: removes
/// the copy of the user of `home`, which the agent would run a second time.
/// Failing to remove it is a warning.
fn use_managed_hooks(
    home: &Path,
    agent: Agent,
    managed: &Path,
    output: &Output,
    ui: &Ui,
) -> Result<(), Error> {
    let name = agent.display_name();
    let path = agent.global_settings_path(home);
    match agent.remove_global_hooks(home) {
        Ok(false) => {}
        Ok(true) => output.text(&format!(
            "Removed the ggshield hook from {}",
            path.display()
        ))?,
        Err(error) => ui.warning(format_args!(
            "Could not remove the ggshield hook from {}, so {name} may run it twice: {}",
            path.display(),
            error
        )),
    }
    output.text(&format!(
        "{name} hooks managed machine-wide in {}",
        styled_path(managed)
    ))?;
    mark_configured(agent);
    Ok(())
}

/// Runs the hook once so that macOS asks for the permission to notify now.
/// Failures are ignored.
fn warm_notifier(command: &HookCommand) {
    let Ok(mut child) = Command::new(command.executable())
        .args(WARM_NOTIFIER_ARGS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Ok(None) = child.wait_timeout(WARM_NOTIFIER_TIMEOUT) {
        let _ = child.kill();
        let _ = child.wait();
    }
}
