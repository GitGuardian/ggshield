use std::io;
use std::path::PathBuf;

use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_client::Error as ClientError;

use crate::error::Cause;

/// A `--user` that the machine does not know.
#[derive(Debug, thiserror::Error)]
#[error("could not resolve home directory for user '{0}'")]
pub struct UnknownUser(pub String);

/// Why a honeytoken could not be placed in, or removed from, a file.
#[derive(Debug, thiserror::Error)]
pub enum PlacementError {
    #[error("invalid honeytoken filename {0:?}")]
    InvalidFilename(String),
    #[error("unsupported deployment method — client may be out of date")]
    UnsupportedMethod,
    #[error("{0} deployment is missing its credentials")]
    MissingCredentials(&'static str),
    #[error("'write' entry missing credentials")]
    MissingWriteCredentials,
    #[error("kubeconfig delete is missing its kubeconfig identity")]
    MissingKubeconfigIdentity,
    #[error("could not parse {}: not a valid AWS credentials/INI file ({location})", path.display())]
    InvalidIni { path: PathBuf, location: String },
    #[error("could not parse {source_name}: not a valid kubeconfig/YAML file ({location})")]
    InvalidKubeconfig {
        source_name: String,
        location: String,
    },
    #[error("the generated kubeconfig {0}")]
    InvalidGeneratedKubeconfig(&'static str),
    #[error(
        "profile [{profile}] in {} already exists with different credentials (access key id \
         and/or secret differ from ours) — refusing to overwrite without --force",
        path.display()
    )]
    ForeignProfile { profile: String, path: PathBuf },
    #[error(
        "kubeconfig entry [{name}] in {} already exists with different content (a real or \
         foreign cluster/user/context reusing our name) — refusing to overwrite without --force",
        path.display()
    )]
    ForeignKubeconfigEntry { name: String, path: PathBuf },
    #[error(
        "kubeconfig {kind} [{name}] in {} is a real {kind} still used by another context — \
         it will not be overwritten (--force does not apply to real principals)",
        path.display()
    )]
    RealPrincipal {
        kind: &'static str,
        name: String,
        path: PathBuf,
    },
    #[error("refusing to edit {}: {reason}", path.display())]
    UnsafeFile { path: PathBuf, reason: String },
    #[error(transparent)]
    FileSystem(#[from] gg_fs::Error),
    #[error("could not {action} {}: {source}", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// A failed request to the endpoint-deployments API.
#[derive(Debug, thiserror::Error)]
pub enum EndpointDeploymentsError {
    #[error("endpoint-deployments API error ({}): {body}", status.as_u16())]
    Status { status: StatusCode, body: String },
    #[error("endpoint-deployments API parse error: {0}")]
    Parse(#[source] serde_json::Error),
    #[error("endpoint-deployments API request error: {0}")]
    Request(#[source] gitguardian_client::Error),
}

impl EndpointDeploymentsError {
    /// Returns whether the error says that the workspace does not offer the
    /// requested honeytoken type: a 403, or a 400 that rejects the `type` field
    /// alone, from an API older than the type.
    pub fn is_type_unavailable(&self) -> bool {
        match self {
            Self::Status {
                status: StatusCode::FORBIDDEN,
                ..
            } => true,
            Self::Status {
                status: StatusCode::BAD_REQUEST,
                body,
            } => {
                let invalid_fields = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|answer| {
                        answer
                            .get("extra")?
                            .as_object()
                            .map(|extra| extra.keys().cloned().collect::<Vec<_>>())
                    });
                invalid_fields.is_some_and(|fields| fields == ["type"])
            }
            _ => false,
        }
    }
}

impl From<ClientError> for EndpointDeploymentsError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Api(ApiError::Status { status, detail }) => Self::Status {
                status,
                body: detail,
            },
            ClientError::Api(ApiError::Deserialize { source, .. }) => Self::Parse(source),
            error => Self::Request(error),
        }
    }
}

impl From<EndpointDeploymentsError> for Cause {
    /// Returns the cause of a failed request. A 401 or a 403 is `Unauthorized`. A
    /// 5xx status or a request that got no response is `ServerUnavailable`.
    fn from(error: EndpointDeploymentsError) -> Self {
        match error {
            EndpointDeploymentsError::Status {
                status: StatusCode::FORBIDDEN,
                ..
            } => Cause::Unauthorized,
            EndpointDeploymentsError::Status { status, body } => {
                Cause::from(ClientError::Api(ApiError::Status {
                    status,
                    detail: body,
                }))
            }
            EndpointDeploymentsError::Parse(source) => Cause::UnexpectedResponse(source),
            EndpointDeploymentsError::Request(error) => Cause::from(error),
        }
    }
}

impl From<PlacementError> for Cause {
    fn from(error: PlacementError) -> Self {
        Cause::Failed(Box::new(error))
    }
}
