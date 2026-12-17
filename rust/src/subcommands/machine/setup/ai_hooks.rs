//! The AI hooks step of `machine setup`: the ggshield hook in the settings of each
//! selected AI coding assistant.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::io::{IsTerminal, stdout};
use std::path::{Path, PathBuf};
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

/// The managed settings file of an agent: a machine-wide file whose hooks the
/// agent runs for every user.
struct ManagedSettings {
    agent: Agent,
    path: PathBuf,
    /// Why the installed agent ignores the file, if it does. Read on first use,
    /// since reading it runs the agent.
    ignored: OnceCell<Option<String>>,
}

impl ManagedSettings {
    /// The managed settings files of the agents that have one.
    fn of_machine() -> Vec<Self> {
        Agent::ALL
            .into_iter()
            .filter_map(|agent| {
                Some(Self {
                    agent,
                    path: agent.managed_settings_path()?,
                    ignored: OnceCell::new(),
                })
            })
            .collect()
    }

    /// Why the installed agent ignores the file, if it does.
    fn ignored(&self) -> Option<&str> {
        self.ignored
            .get_or_init(|| self.agent.managed_hooks_warning())
            .as_deref()
    }

    /// Whether the agent runs the ggshield hook of the file: the file holds a
    /// working hook and the installed agent reads it.
    fn runs_hook(&self, command: &HookCommand) -> bool {
        self.agent.has_managed_hook(&self.path, command) && self.ignored().is_none()
    }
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
        let managed = ManagedSettings::of_machine();
        if Privilege::current() == Privilege::Root {
            return Ok(self.run_for_each_user(&command, &managed));
        }
        let home = Locations::current().dir(Dir::Home)?;
        let summary = install_all_agent_hooks(
            &home,
            self.only,
            self.exclude,
            &command,
            &managed,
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
    fn run_for_each_user(&self, command: &HookCommand, managed: &[ManagedSettings]) -> StepOutcome {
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
        for settings in managed {
            let agent = settings.agent;
            let wanted = if self.only.is_empty() {
                // Root only checks for the folder: its contents are read as each user.
                !self.exclude.contains(&agent)
                    && targets
                        .iter()
                        .any(|target| agent.has_config_folder(&target.home))
            } else {
                self.only.contains(&agent)
            };
            if wanted && !install_managed_hooks(settings, command, self.output, ui) {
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
                install_all_agent_hooks(
                    &target.home,
                    &only,
                    &exclude,
                    command,
                    managed,
                    self.output,
                    ui,
                )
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
/// in `home`, less `exclude`. An agent that runs the hook of its file in
/// `managed` gets no hook of its own. The error is a settings file that cannot
/// be used.
fn install_all_agent_hooks(
    home: &Path,
    only: &[Agent],
    exclude: &[Agent],
    command: &HookCommand,
    managed: &[ManagedSettings],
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
        let managed = managed.iter().find(|settings| settings.agent == agent);
        install_agent_hooks(home, agent, command, managed, output, ui)?;
        summary.configured += 1;
        let managed_path = managed.map(|settings| settings.path.as_path());
        summary.agents.push(AgentReport {
            agent,
            hook: agent.installed_hook(home, managed_path, command),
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

/// Installs the hook of an agent in its managed settings file, for every user,
/// and prints what the install did. Returns whether it succeeded: a failure is
/// a warning.
fn install_managed_hooks(
    settings: &ManagedSettings,
    command: &HookCommand,
    output: &Output,
    ui: &Ui,
) -> bool {
    let (agent, path) = (settings.agent, settings.path.as_path());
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
    if let Some(warning) = settings.ignored() {
        ui.warning(format_args!("  {warning}"));
    }
    true
}

/// Installs the hook of `agent` and prints what the install did. A hook slot that
/// another command holds is a warning, not a failure. When the agent runs the
/// hook of its managed settings file `managed`, the hook of the user is removed
/// instead: the agent would run both.
fn install_agent_hooks(
    home: &Path,
    agent: Agent,
    command: &HookCommand,
    managed: Option<&ManagedSettings>,
    output: &Output,
    ui: &Ui,
) -> Result<(), Error> {
    if let Some(settings) = managed.filter(|settings| settings.runs_hook(command)) {
        return use_managed_hooks(home, agent, &settings.path, output, ui);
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

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::{TempDir, tempdir};
    use tracing::level_filters::LevelFilter;

    use super::*;

    /// A temporary folder with a ggshield executable, the hook command that runs
    /// it, and an output to a file of the folder.
    fn ggshield() -> (TempDir, HookCommand, Output) {
        let folder = tempdir().expect("a temporary folder");
        let executable = folder.path().join("ggshield");
        write(&executable, "").expect("the executable is written");
        let command = HookCommand::new(&executable);
        let output = Output::new(Some(folder.path().join("output.txt")));
        (folder, command, output)
    }

    /// The managed settings file of Codex at `path`, which an installed Codex
    /// ignores for the reason `ignored`, if any.
    fn codex_managed(path: PathBuf, ignored: Option<&str>) -> ManagedSettings {
        ManagedSettings {
            agent: Agent::Codex,
            path,
            ignored: OnceCell::from(ignored.map(str::to_owned)),
        }
    }

    /// Whether the global settings of Codex in `home` hold a working ggshield
    /// hook.
    fn has_user_hook(home: &Path, command: &HookCommand) -> bool {
        Agent::Codex
            .installed_hook(home, None, command)
            .hooks_installed
    }

    /// Runs the Codex install of a user of `home`.
    fn install_codex(
        home: &Path,
        command: &HookCommand,
        managed: &ManagedSettings,
        output: &Output,
    ) -> SetupSummary {
        install_all_agent_hooks(
            home,
            &[Agent::Codex],
            &[],
            command,
            std::slice::from_ref(managed),
            output,
            &Ui::new(LevelFilter::OFF),
        )
        .expect("the install succeeds")
    }

    /// GIVEN a user with the Codex hook, and managed settings holding a working
    /// hook that the installed Codex reads
    /// WHEN the AI hooks of the user are installed
    /// THEN the hook of the user is removed, and the reported hook is the
    /// managed one.
    #[test]
    fn a_working_managed_hook_replaces_the_user_hook() {
        let (folder, command, output) = ggshield();
        let home = tempdir().expect("a temporary home");
        Agent::Codex
            .install_global_hooks(home.path(), &command)
            .expect("the user install succeeds");
        let managed = codex_managed(folder.path().join("requirements.toml"), None);
        Agent::Codex
            .install_managed_hooks(&managed.path, &command)
            .expect("the managed install succeeds");

        let summary = install_codex(home.path(), &command, &managed, &output);

        assert!(!has_user_hook(home.path(), &command));
        assert!(summary.agents[0].hook.hooks_installed);
    }

    /// GIVEN managed settings that cannot be written
    /// WHEN root installs the managed hook, then the AI hooks of a user
    /// THEN the managed install fails, and the user gets their own hook.
    #[test]
    fn a_failed_managed_write_falls_back_to_the_user_hook() {
        let (folder, command, output) = ggshield();
        let home = tempdir().expect("a temporary home");
        let blocker = folder.path().join("blocker");
        write(&blocker, "").expect("the blocker is written");
        let managed = codex_managed(blocker.join("requirements.toml"), None);

        let installed =
            install_managed_hooks(&managed, &command, &output, &Ui::new(LevelFilter::OFF));
        let summary = install_codex(home.path(), &command, &managed, &output);

        assert!(!installed);
        assert!(has_user_hook(home.path(), &command));
        assert!(summary.agents[0].hook.hooks_installed);
    }

    /// GIVEN managed settings holding a working hook, and a Codex too old to
    /// read them
    /// WHEN the AI hooks of a user are installed
    /// THEN the user keeps their own hook.
    #[test]
    fn an_old_codex_keeps_the_user_hook() {
        let (folder, command, output) = ggshield();
        let home = tempdir().expect("a temporary home");
        let managed = codex_managed(
            folder.path().join("requirements.toml"),
            Some("Codex 0.123.0 ignores the managed hooks"),
        );
        Agent::Codex
            .install_managed_hooks(&managed.path, &command)
            .expect("the managed install succeeds");

        install_codex(home.path(), &command, &managed, &output);

        assert!(has_user_hook(home.path(), &command));
    }
}
