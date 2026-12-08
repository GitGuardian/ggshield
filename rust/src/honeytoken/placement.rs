//! Writes a honeytoken deployment into its file, or removes it, in the home
//! directory of a user.

use std::path::Path;

use gitguardian_api::models::endpoint_deployment::EndpointDeployment;
use gitguardian_api::models::endpoint_deployment::method::DeploymentMethod;

use crate::honeytoken::PlacementError;
use crate::honeytoken::aws_profile::{self, AwsCredentials};
use crate::honeytoken::kubeconfig::{self, Identity};
use crate::honeytoken::secure_file::{Ownership, PlacementDir};

/// The directory of the AWS files under a home.
const AWS_DIRECTORY: &str = ".aws";

/// The directory of the kubeconfig files under a home.
const KUBE_DIRECTORY: &str = ".kube";

/// The new content of a file that a honeytoken is written into.
#[derive(Debug)]
pub enum FileEdit {
    /// The file already holds the honeytoken.
    Unchanged,
    Write(String),
}

/// The new content of a file that a honeytoken is removed from.
#[derive(Debug)]
pub enum RemoveDecision {
    AlreadyAbsent,
    /// The entry of the honeytoken holds another token, and is kept.
    ForeignKept,
    Write(String),
    /// Nothing else is left in the file.
    Delete,
}

/// The result of writing a honeytoken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    Wrote,
    AlreadyCurrent,
}

/// The result of removing a honeytoken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    AlreadyAbsent,
    /// The entry of the honeytoken holds another token, and is kept.
    ForeignKept,
}

/// Whether an entry of the same name with other content may be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    Refuse,
    Force,
}

/// Where a deployment goes, and what it holds.
enum Placement<'deployment> {
    Aws {
        file_name: &'deployment str,
        section: String,
        credentials: Option<AwsCredentials<'deployment>>,
        expected_access_key_id: Option<&'deployment str>,
    },
    Kubeconfig {
        file_name: &'deployment str,
        /// `None` when the token of the deployment has no kubeconfig. Boxed, so
        /// that the variant is not much larger than the other.
        identity: Option<Box<Identity>>,
    },
}

impl<'deployment> Placement<'deployment> {
    fn from_deployment(
        deployment: &'deployment EndpointDeployment,
    ) -> Result<Self, PlacementError> {
        let config = deployment.config.as_ref();
        let file_name = config
            .and_then(|config| config.filename.as_deref())
            .unwrap_or_default();
        let profile_name = config
            .and_then(|config| config.profile_name.as_deref())
            .unwrap_or_default();
        if matches!(file_name, "" | "." | "..") || file_name.contains(['/', '\\']) {
            return Err(PlacementError::InvalidFilename(file_name.to_owned()));
        }
        let token = deployment.token.as_ref();
        let access_key_id = token.and_then(|token| token.access_token_id.as_deref());
        let credentials = access_key_id
            .zip(token.and_then(|token| token.secret_key.as_deref()))
            .map(|(access_key_id, secret_key)| AwsCredentials {
                access_key_id,
                secret_key,
            });
        match deployment.method {
            DeploymentMethod::AwsCredentials => Ok(Self::Aws {
                file_name,
                section: profile_name.to_owned(),
                credentials,
                expected_access_key_id: access_key_id,
            }),
            // The AWS config file prefixes the name of a profile.
            DeploymentMethod::AwsConfigProfile => Ok(Self::Aws {
                file_name,
                section: format!("profile {profile_name}"),
                credentials,
                expected_access_key_id: access_key_id,
            }),
            DeploymentMethod::Kubeconfig => {
                let identity = match (
                    token.and_then(|token| token.kubeconfig.as_deref()),
                    token.and_then(|token| token.context_name.as_deref()),
                ) {
                    (Some(generated), Some(context_name)) => {
                        Some(Box::new(Identity::new(generated, context_name)?))
                    }
                    _ => None,
                };
                Ok(Self::Kubeconfig {
                    file_name,
                    identity,
                })
            }
            _ => Err(PlacementError::UnsupportedMethod),
        }
    }
}

/// Writes `deployment` into its file under `home`, and keeps the directory of
/// the file private. With `owner`, the file and its directory are handed to that
/// user.
pub fn write(
    deployment: &EndpointDeployment,
    home: &Path,
    overwrite: Overwrite,
    owner: Option<Ownership>,
) -> Result<WriteOutcome, PlacementError> {
    match Placement::from_deployment(deployment)? {
        Placement::Aws {
            file_name,
            section,
            credentials,
            ..
        } => {
            let credentials = credentials.ok_or(PlacementError::MissingCredentials("aws"))?;
            let dir = PlacementDir::create(&home.join(AWS_DIRECTORY))?;
            let text = dir.read(file_name)?;
            let path = dir.file_path(file_name);
            let edit = aws_profile::with_profile(&text, &path, &section, credentials, overwrite)?;
            write_edit(&dir, file_name, edit, owner)
        }
        Placement::Kubeconfig {
            file_name,
            identity,
        } => {
            let identity = identity.ok_or(PlacementError::MissingCredentials("kubeconfig"))?;
            let dir = PlacementDir::create(&home.join(KUBE_DIRECTORY))?;
            let text = dir.read(file_name)?;
            let path = dir.file_path(file_name);
            let edit = kubeconfig::with_identity(&text, &path, &identity, overwrite)?;
            write_edit(&dir, file_name, edit, owner)
        }
    }
}

/// Removes `deployment` from its file under `home`. A file left empty is
/// deleted. Otherwise, with `owner`, the file and its directory are handed to
/// that user.
pub fn remove(
    deployment: &EndpointDeployment,
    home: &Path,
    owner: Option<Ownership>,
) -> Result<RemoveOutcome, PlacementError> {
    match Placement::from_deployment(deployment)? {
        Placement::Aws {
            file_name,
            section,
            expected_access_key_id,
            ..
        } => {
            let Some(dir) = PlacementDir::open(&home.join(AWS_DIRECTORY))? else {
                return Ok(RemoveOutcome::AlreadyAbsent);
            };
            let text = dir.read(file_name)?;
            let path = dir.file_path(file_name);
            let decision =
                aws_profile::without_profile(&text, &path, &section, expected_access_key_id)?;
            apply_removal(&dir, file_name, decision, owner)
        }
        Placement::Kubeconfig {
            file_name,
            identity,
        } => {
            // The token of a kubeconfig deployment identifies its entries.
            let identity = identity.ok_or(PlacementError::MissingKubeconfigIdentity)?;
            let Some(dir) = PlacementDir::open(&home.join(KUBE_DIRECTORY))? else {
                return Ok(RemoveOutcome::AlreadyAbsent);
            };
            let text = dir.read(file_name)?;
            let path = dir.file_path(file_name);
            let decision = kubeconfig::without_identity(&text, &path, &identity)?;
            apply_removal(&dir, file_name, decision, owner)
        }
    }
}

/// Writes the file `file_name` of `dir` as `edit` says.
fn write_edit(
    dir: &PlacementDir,
    file_name: &str,
    edit: FileEdit,
    owner: Option<Ownership>,
) -> Result<WriteOutcome, PlacementError> {
    match edit {
        FileEdit::Unchanged => Ok(WriteOutcome::AlreadyCurrent),
        FileEdit::Write(content) => {
            dir.write(file_name, &content, owner)?;
            dir.make_private(owner)?;
            Ok(WriteOutcome::Wrote)
        }
    }
}

/// Writes or deletes the file `file_name` of `dir` as `decision` says.
fn apply_removal(
    dir: &PlacementDir,
    file_name: &str,
    decision: RemoveDecision,
    owner: Option<Ownership>,
) -> Result<RemoveOutcome, PlacementError> {
    match decision {
        RemoveDecision::AlreadyAbsent => Ok(RemoveOutcome::AlreadyAbsent),
        RemoveDecision::ForeignKept => Ok(RemoveOutcome::ForeignKept),
        RemoveDecision::Delete => {
            dir.remove(file_name)?;
            Ok(RemoveOutcome::Removed)
        }
        RemoveDecision::Write(content) => {
            dir.write(file_name, &content, owner)?;
            dir.make_private(owner)?;
            Ok(RemoveOutcome::Removed)
        }
    }
}
