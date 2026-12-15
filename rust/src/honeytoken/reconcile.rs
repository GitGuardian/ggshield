//! Reconciles the honeytokens of a user with GitGuardian: gets the deployments
//! of the user, applies each to the files of the user, and reports the result of
//! each to GitGuardian.

use gitguardian_api::api::v1::endpoint_deployment::{
    ConfirmEndpointDeployment, CreateEndpointDeployment, ListEndpointDeployments, MachineInfo,
};
use gitguardian_api::models::endpoint_deployment::EndpointDeployment;
use gitguardian_api::models::endpoint_deployment::action::DeploymentAction;
use gitguardian_api::models::endpoint_deployment::config::DeploymentConfig;
use gitguardian_api::models::endpoint_deployment::method::DeploymentMethod;
use gitguardian_api::models::endpoint_deployment::status::DeploymentStatus;
use gitguardian_client::ureq::Client;
use indexmap::IndexMap;

use crate::error::Error;
use crate::honeytoken::placement::{self, Overwrite, RemoveOutcome, WriteOutcome};
use crate::honeytoken::secure_file::Ownership;
use crate::honeytoken::{EndpointDeploymentsError, PlacementError};
use crate::machine_users::{Privilege, Target};
use crate::output::Output;
use crate::ui::Ui;

/// A type of honeytoken that can be planted on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoneytokenType {
    Aws,
    Kubeconfig,
}

impl HoneytokenType {
    /// Every type, in the order they are requested.
    pub const ALL: [Self; 2] = [Self::Aws, Self::Kubeconfig];

    /// The name of the type in the API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Kubeconfig => "kubeconfig",
        }
    }
}

/// What a reconciliation asks GitGuardian for, and how it applies the answer.
#[derive(Debug, Clone)]
pub struct ReconcileRequest {
    /// The type of a new deployment. `None` requests every type, each with its
    /// default placement.
    pub honeytoken_type: Option<HoneytokenType>,
    /// The placement of a new deployment. Only with a single type.
    pub method: Option<DeploymentMethod>,
    /// The file name and the profile name of a new deployment. `None` uses the
    /// defaults of the API.
    pub config: Option<DeploymentConfig>,
    /// Whether an entry of another honeytoken or of the user may be replaced.
    pub force: bool,
    /// Whether to list the existing deployments, without creating any, and only
    /// remove the revoked ones.
    pub remove_only: bool,
}

/// The number of deployments by result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub written: usize,
    /// The deployments that were already in their file.
    pub skipped: usize,
    pub removed: usize,
    pub failed: usize,
    /// The deployments to write that `remove_only` left out.
    pub suppressed: usize,
}

/// A honeytoken type that the workspace does not offer.
#[derive(Debug)]
pub struct UnavailableType {
    pub honeytoken_type: HoneytokenType,
    /// The answer of the API.
    pub error: EndpointDeploymentsError,
}

/// The result of the reconciliation of one user.
#[derive(Debug, Default)]
pub struct Reconciliation {
    /// The deployments by result. `None` if no deployment could be read.
    pub counts: Option<Counts>,
    pub unavailable_types: Vec<UnavailableType>,
    /// The failures, each already shown on the `Ui`. Any failure fails the run.
    pub failures: Vec<Error>,
}

/// The deployments of every type, and what went wrong while creating them.
struct AllTypes {
    /// `None` if no type could be created.
    deployments: Option<Vec<EndpointDeployment>>,
    reconciliation: Reconciliation,
}

/// The deployments applied to the files, by result, and the failures.
struct Applied {
    counts: Counts,
    failures: Vec<Error>,
}

/// Reconciles the honeytokens of `target`, as `request` asks. Each failure is
/// shown on `ui`, prefixed with the name of the user, and the reconciliation
/// goes on with the next deployment. With `Privilege::Root`, the files are handed
/// to the user.
pub fn reconcile(
    client: &Client,
    target: &Target,
    request: &ReconcileRequest,
    privilege: Privilege,
    ui: &Ui,
) -> Reconciliation {
    let mut reconciliation = Reconciliation::default();
    let user = &target.username;
    let machine_info = target.machine_info();
    let deployments = if request.remove_only {
        let listing = ListEndpointDeployments::new(&machine_info.machine_id, user);
        client.send(&listing).map(|answer| answer.deployments)
    } else if let Some(honeytoken_type) = request.honeytoken_type {
        let mut creation = CreateEndpointDeployment::new(machine_info);
        creation.deployment_type = Some(honeytoken_type.as_str().to_owned());
        creation.method = request.method.clone();
        creation.config = request.config.clone();
        client.send(&creation).map(|answer| answer.deployments)
    } else {
        let all_types = reconcile_all_types(client, machine_info, user, ui);
        reconciliation = all_types.reconciliation;
        match all_types.deployments {
            Some(deployments) => Ok(deployments),
            None => return reconciliation,
        }
    };
    let deployments = match deployments {
        Ok(deployments) => deployments,
        Err(error) => {
            let error = EndpointDeploymentsError::from(error);
            ui.info(format_args!("[{user}] {error}"));
            reconciliation.failures.push(
                Error::from(error)
                    .context(format!("The honeytokens of {user} could not be requested.")),
            );
            return reconciliation;
        }
    };
    let applied = apply_deployments(client, target, request, privilege, &deployments, ui);
    reconciliation.counts = Some(applied.counts);
    reconciliation.failures.extend(applied.failures);
    reconciliation
}

/// Creates the deployments of every type and returns their union.
fn reconcile_all_types(
    client: &Client,
    machine_info: MachineInfo,
    user: &str,
    ui: &Ui,
) -> AllTypes {
    let mut reconciliation = Reconciliation::default();
    // Each answer lists every live deployment of the user, so they are merged by id.
    // A type the workspace does not offer is skipped, unless no type is offered.
    let mut merged = IndexMap::new();
    let mut errors = Vec::new();
    for honeytoken_type in HoneytokenType::ALL {
        let mut creation = CreateEndpointDeployment::new(machine_info.clone());
        creation.deployment_type = Some(honeytoken_type.as_str().to_owned());
        match client.send(&creation) {
            Ok(answer) => {
                for deployment in answer.deployments {
                    merged.insert(deployment.id.clone(), deployment);
                }
            }
            Err(error) => errors.push((honeytoken_type, EndpointDeploymentsError::from(error))),
        }
    }
    let none_created = errors.len() == HoneytokenType::ALL.len();
    for (honeytoken_type, error) in errors {
        if !none_created && error.is_type_unavailable() {
            reconciliation.unavailable_types.push(UnavailableType {
                honeytoken_type,
                error,
            });
            continue;
        }
        let type_name = honeytoken_type.as_str();
        ui.info(format_args!("[{user}] {type_name}: {error}"));
        reconciliation
            .failures
            .push(Error::from(error).context(format!(
                "The {type_name} honeytokens of {user} could not be requested."
            )));
    }
    let deployments = if none_created {
        None
    } else {
        Some(merged.into_values().collect())
    };
    AllTypes {
        deployments,
        reconciliation,
    }
}

/// Applies `deployments` to the files of `target` and confirms each to
/// GitGuardian. The removals come first, so that a rotation frees the name of
/// the entry before the new one is written.
fn apply_deployments(
    client: &Client,
    target: &Target,
    request: &ReconcileRequest,
    privilege: Privilege,
    deployments: &[EndpointDeployment],
    ui: &Ui,
) -> Applied {
    let user = &target.username;
    let owner = Ownership::from_target(target, privilege);
    let overwrite = if request.force {
        Overwrite::Force
    } else {
        Overwrite::Refuse
    };
    let mut counts = Counts::default();
    let mut failures: Vec<Error> = Vec::new();
    let confirm = |deployment: &EndpointDeployment, status: DeploymentStatus| {
        let name = status_name(&status);
        if let Err(error) = client.send(&ConfirmEndpointDeployment::new(&deployment.id, status)) {
            let error = EndpointDeploymentsError::from(error);
            ui.info(format_args!(
                "[{user}] could not confirm deployment {} as {name}: {error}",
                deployment.id
            ));
        }
    };

    let removals = deployments
        .iter()
        .filter(|deployment| deployment.action == Some(DeploymentAction::Delete));
    for deployment in removals {
        match placement::remove(deployment, &target.home, owner) {
            Ok(outcome) => {
                // The entry holds another token, so the revoked one is no longer
                // on disk. Reporting a failure would never clear: the next runs
                // would fail on the same entry.
                if outcome == RemoveOutcome::ForeignKept {
                    ui.info(format_args!(
                        "[{user}] deployment {}: entry holds a different token, left untouched",
                        deployment.id
                    ));
                }
                confirm(deployment, DeploymentStatus::Removed);
                counts.removed += 1;
            }
            Err(error) => {
                ui.info(format_args!("[{user}] {error}"));
                confirm(deployment, DeploymentStatus::Failed);
                failures.push(
                    Error::from(error)
                        .context(format!("Deployment {} of {user} failed.", deployment.id)),
                );
                counts.failed += 1;
            }
        }
    }

    let writes = deployments
        .iter()
        .filter(|deployment| deployment.action == Some(DeploymentAction::Write));
    if request.remove_only {
        counts.suppressed = writes.count();
    } else {
        for deployment in writes {
            let refusal = if !is_known_method(&deployment.method) {
                Some((
                    format!("deployment {}: ", deployment.id),
                    PlacementError::UnsupportedMethod,
                ))
            } else if deployment.token.is_none() {
                Some((String::new(), PlacementError::MissingWriteCredentials))
            } else {
                None
            };
            if let Some((prefix, error)) = refusal {
                ui.info(format_args!("[{user}] {prefix}{error}"));
                confirm(deployment, DeploymentStatus::Failed);
                failures.push(
                    Error::from(error)
                        .context(format!("Deployment {} of {user} failed.", deployment.id)),
                );
                counts.failed += 1;
                continue;
            }
            match placement::write(deployment, &target.home, overwrite, owner) {
                Ok(WriteOutcome::Wrote) => {
                    confirm(deployment, DeploymentStatus::Planted);
                    counts.written += 1;
                }
                Ok(WriteOutcome::AlreadyCurrent) => {
                    confirm(deployment, DeploymentStatus::Planted);
                    counts.skipped += 1;
                }
                Err(error) => {
                    ui.info(format_args!("[{user}] {error}"));
                    confirm(deployment, DeploymentStatus::Failed);
                    failures.push(
                        Error::from(error)
                            .context(format!("Deployment {} of {user} failed.", deployment.id)),
                    );
                    counts.failed += 1;
                }
            }
        }
    }

    // An action of a newer API is skipped.
    for deployment in deployments {
        if matches!(
            deployment.action,
            Some(DeploymentAction::Write | DeploymentAction::Delete)
        ) {
            continue;
        }
        ui.info(format_args!(
            "[{user}] ignoring unknown action for deployment {} — client may be out of date",
            deployment.id
        ));
    }
    Applied { counts, failures }
}

fn is_known_method(method: &DeploymentMethod) -> bool {
    matches!(
        method,
        DeploymentMethod::AwsCredentials
            | DeploymentMethod::AwsConfigProfile
            | DeploymentMethod::Kubeconfig
    )
}

/// The name of `status` in the API.
fn status_name(status: &DeploymentStatus) -> &'static str {
    match status {
        DeploymentStatus::Planted => "planted",
        DeploymentStatus::Failed => "failed",
        DeploymentStatus::Removed => "removed",
        _ => "pending",
    }
}

/// Reconciles the honeytokens of each of `targets`, as `request` asks, and
/// writes one line per user on `output`: the types that the workspace does not
/// offer, and the counts of a reconciliation without failure. The counts of a
/// reconciliation with failures are a message on `ui`. Returns the failures of
/// every user. The error is a line that cannot be written.
pub fn reconcile_targets(
    client: &Client,
    targets: &[Target],
    request: &ReconcileRequest,
    privilege: Privilege,
    output: &Output,
    ui: &Ui,
) -> Result<Vec<Error>, Error> {
    let mut failures = Vec::new();
    for target in targets {
        let reconciliation = reconcile(client, target, request, privilege, ui);
        let user = &target.username;
        for unavailable in &reconciliation.unavailable_types {
            output.text(&format!(
                "[{user}] {} honeytokens are not available on this workspace, skipped ({})",
                unavailable.honeytoken_type.as_str(),
                unavailable.error
            ))?;
        }
        if let Some(counts) = reconciliation.counts {
            let results = format!(
                "{} written, {} skipped, {} removed",
                counts.written, counts.skipped, counts.removed
            );
            let suppressed = suppressed_writes(counts);
            if counts.failed == 0 {
                output.text(&format!("[{user}] reconciled — {results}{suppressed}"))?;
            } else {
                ui.info(format_args!(
                    "[{user}] reconciled with {} failure(s) ({results}){suppressed}",
                    counts.failed
                ));
            }
        }
        failures.extend(reconciliation.failures);
    }
    Ok(failures)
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
