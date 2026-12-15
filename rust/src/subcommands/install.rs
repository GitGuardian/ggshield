//! `ggshield install`: installs ggshield as a git pre-commit or pre-push hook.

use std::path::PathBuf;

use clap::{ArgMatches, Args, ValueEnum};

use crate::config::{Logging, Sources};
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::git::Git;
use crate::git_hooks::{
    ExistingHook, GitHookError, HookReaders, HookType, HooksScope, LocalHook, configure_hooks_dir,
    create_hook, local_hooks_dir,
};
use crate::output::{Output, styled_path};
use crate::subcommands::{git, start};

/// The options of `ggshield install`. They declare no help flag, so that
/// `--help` goes to Python, whose help also describes the hook types of AI
/// coding assistants.
#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Hook installation mode.
    #[arg(short, long, value_enum)]
    mode: InstallMode,
    /// Type of hook to install.
    #[arg(short = 't', long, value_enum, default_value_t = HookType::PreCommit)]
    hook_type: HookType,
    /// Overwrite any existing hook script.
    #[arg(short, long)]
    force: bool,
    /// Append to existing script.
    #[arg(short, long)]
    append: bool,
}

/// Where the hook is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum InstallMode {
    /// In the repository of the current directory.
    Local,
    /// In the global hooks directory of git, for every repository.
    Global,
}

/// Runs `ggshield install` and returns its exit code.
pub fn run(args: InstallArgs, matches: ArgMatches) -> Result<ExitCode, Failure> {
    ExitCodePolicy::default().apply(
        install(&args, matches).map_err(|error| match error.cause() {
            Cause::GitHook(GitHookError::AlreadyExists(_)) => {
                error.context("Use --force to override or --append to add to current script")
            }
            _ => error,
        }),
    )
}

/// Installs the hook and prints where it went.
fn install(args: &InstallArgs, matches: ArgMatches) -> Result<ExitCode, Error> {
    let sources = Sources::load(matches)?;
    start(&Logging::load(&sources)?, sources.warnings())?;
    let hook_path = install_hook(&git(&sources)?, args)?;
    let path = styled_path(&hook_path);
    Output::new(None).text(&format!(
        "{} successfully added in {path}",
        args.hook_type.name()
    ))?;
    Ok(ExitCode::Success)
}

/// Writes the hook script in the hooks directory of `args.mode`, and returns its
/// path. With `--append`, `--force` has no effect.
fn install_hook(git: &Git, args: &InstallArgs) -> Result<PathBuf, GitHookError> {
    let existing = if args.append {
        ExistingHook::Append
    } else if args.force {
        ExistingHook::Replace
    } else {
        ExistingHook::Keep
    };
    match args.mode {
        InstallMode::Global => {
            let hooks_dir = configure_hooks_dir(&git.user_config()?, HooksScope::Global)?;
            create_hook(
                &hooks_dir,
                args.hook_type,
                LocalHook::Run,
                existing,
                HookReaders::Owner,
            )
        }
        InstallMode::Local => {
            let hooks_dir = local_hooks_dir(&git.current_repository()?)?;
            create_hook(
                &hooks_dir,
                args.hook_type,
                LocalHook::Ignore,
                existing,
                HookReaders::Owner,
            )
        }
    }
}
