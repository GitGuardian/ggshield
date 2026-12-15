//! `ggshield honeytoken plant`: plants honeytokens for the users of this machine,
//! and keeps them synchronized with GitGuardian.

use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{ArgMatches, Args, CommandFactory, ValueEnum};
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_api::models::endpoint_deployment::config::DeploymentConfig;
use gitguardian_api::models::endpoint_deployment::method::DeploymentMethod;

use crate::cli::{CommandInfo, GGShield};
use crate::config::Sources;
use crate::error::{Cause, Error};
use crate::exit_code::{ExitCode, ExitCodePolicy, Failure};
use crate::honeytoken::{
    Counts, HoneytokenType, Privilege, ReconcileRequest, Target, reconcile, resolve_targets,
};
use crate::output::Output;
use crate::subcommands::build_config_and_services;
use crate::telemetry::Telemetry;

/// The options of `ggshield honeytoken plant`.
#[derive(Debug, Args)]
pub struct PlantArgs {
    /// Honeytoken type to create for this machine. `all` creates every type the
    /// workspace offers, each with its default placement, so it cannot be combined
    /// with --method, --filename or --profile-name. Existing deployments of every
    /// type are synchronized regardless.
    #[arg(long = "type", value_enum, ignore_case = true, default_value_t = TypeArg::Aws)]
    honeytoken_type: TypeArg,
    /// Placement method for a new deployment (defaults to the type's method).
    #[arg(long, value_enum)]
    method: Option<MethodArg>,
    /// Override the on-disk basename for a new deployment (safe charset only).
    #[arg(long)]
    filename: Option<String>,
    /// Override the AWS profile/section name for a new deployment (AWS methods only).
    #[arg(long)]
    profile_name: Option<String>,
    /// Target OS user (defaults to the current user; as root, narrows the fan-out).
    #[arg(long)]
    user: Option<String>,
    /// Override the resolved home directory (single-user; testing).
    #[arg(long)]
    user_dir: Option<PathBuf>,
    /// Overwrite the honeytoken entry (AWS profile or kubeconfig context) if it
    /// exists and is not ours. Never touches a cluster/user a real context still uses.
    #[arg(long)]
    force: bool,
    /// Print the resolved planting targets and exit (no API call, no disk writes).
    #[arg(long)]
    list_targets: bool,
    /// Cleanup-only: read current state (read-only) and apply only `delete` actions.
    #[arg(long)]
    remove_only: bool,
}

impl PlantArgs {
    /// Whether the plant command specifies custom placement options
    fn has_custom_placement(&self) -> bool {
        self.method.is_some() || self.filename.is_some() || self.profile_name.is_some()
    }
}

/// The values of `--type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TypeArg {
    Aws,
    Kubeconfig,
    All,
}

/// The values of `--method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
enum MethodArg {
    AwsCredentials,
    AwsConfigProfile,
    Kubeconfig,
}

impl From<MethodArg> for DeploymentMethod {
    fn from(method: MethodArg) -> Self {
        match method {
            MethodArg::AwsCredentials => Self::AwsCredentials,
            MethodArg::AwsConfigProfile => Self::AwsConfigProfile,
            MethodArg::Kubeconfig => Self::Kubeconfig,
        }
    }
}

/// Runs `ggshield honeytoken plant` with the sources of `matches`.
pub fn run(
    args: PlantArgs,
    matches: ArgMatches,
    command: CommandInfo,
) -> Result<ExitCode, Failure> {
    let sources = match Sources::load(matches) {
        Ok(sources) => sources,
        Err(error) => return ExitCodePolicy::default().apply(Err(error)),
    };
    ExitCodePolicy::default().apply(run_command(args, &sources, &command))
}

/// Plants the honeytokens of each target user and reconciles them with
/// GitGuardian. Returns `Cause::DeploymentFailures` if a deployment failed.
fn run_command(
    args: PlantArgs,
    sources: &Sources,
    command: &CommandInfo,
) -> Result<ExitCode, Error> {
    let (config, services) = build_config_and_services(sources)?;
    let honeytoken_type = match args.honeytoken_type {
        TypeArg::Aws => Some(HoneytokenType::Aws),
        TypeArg::Kubeconfig => Some(HoneytokenType::Kubeconfig),
        TypeArg::All => None,
    };
    if honeytoken_type.is_none() && args.has_custom_placement() {
        let message = "--type all uses each type's default placement: --method, --filename and \
                       --profile-name cannot be combined with it.";
        return Err(
            Cause::Usage(GGShield::command().error(ErrorKind::ArgumentConflict, message)).into(),
        );
    }
    let targets = resolve_targets(args.user.as_deref(), args.user_dir.as_deref())?;
    if targets.is_empty() {
        return Err(Cause::NoTargetUsers.into());
    }
    let output = Output::new(None);
    if args.list_targets {
        output.text(&target_list(&targets, honeytoken_type))?;
        return Ok(ExitCode::Success);
    }

    let telemetry = Telemetry::new(command, &config);
    let client = services
        .api_client(&config, &telemetry)
        .scopes(&[ApiTokenScope::HoneytokensWrite])
        .build()?;
    let deployment_config = if args.filename.is_some() || args.profile_name.is_some() {
        Some(DeploymentConfig {
            filename: args.filename,
            profile_name: args.profile_name,
        })
    } else {
        None
    };
    let request = ReconcileRequest {
        honeytoken_type,
        method: args.method.map(DeploymentMethod::from),
        config: deployment_config,
        force: args.force,
        remove_only: args.remove_only,
    };
    let privilege = Privilege::current();
    let mut failures = Vec::new();
    for target in &targets {
        let reconciliation = reconcile(&client, target, &request, privilege, &services.ui);
        for unavailable in &reconciliation.unavailable_types {
            output.text(&format!(
                "[{}] {} honeytokens are not available on this workspace, skipped ({})",
                target.username,
                unavailable.honeytoken_type.as_str(),
                unavailable.error
            ))?;
        }
        if let Some(counts) = reconciliation.counts {
            let user = &target.username;
            let results = format!(
                "{} written, {} skipped, {} removed",
                counts.written, counts.skipped, counts.removed
            );
            let suppressed = suppressed_writes(counts);
            if counts.failed == 0 {
                output.text(&format!("[{user}] reconciled — {results}{suppressed}"))?;
            } else {
                services.ui.info(format_args!(
                    "[{user}] reconciled with {} failure(s) ({results}){suppressed}",
                    counts.failed
                ));
            }
        }
        failures.extend(reconciliation.failures);
    }
    if failures.is_empty() {
        Ok(ExitCode::Success)
    } else {
        Err(Cause::DeploymentFailures(failures).into())
    }
}

/// Returns the list of the users that `--list-targets` prints.
fn target_list(targets: &[Target], honeytoken_type: Option<HoneytokenType>) -> String {
    let type_name = honeytoken_type.map_or("all", HoneytokenType::as_str);
    let mut text = format!(
        "Would plant for {} user(s) [type={type_name}]:",
        targets.len()
    );
    for target in targets {
        let uid = target
            .uid
            .map_or_else(|| "-".to_owned(), |uid| uid.to_string());
        text.push_str(&format!(
            "\n  {}  (uid {uid})  at {}",
            target.username,
            target.home.display()
        ));
    }
    text
}

/// Returns the note on the writes that `--remove-only` skipped, if any.
fn suppressed_writes(counts: Counts) -> String {
    if counts.suppressed == 0 {
        return String::new();
    }
    format!(
        " (remove-only: {} planting action(s) skipped)",
        counts.suppressed
    )
}
