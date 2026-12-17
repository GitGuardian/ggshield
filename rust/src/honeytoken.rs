//! Honeytokens planted on this machine: their entries in the files of each user,
//! and their reconciliation with GitGuardian.

mod aws_profile;
mod error;
mod kubeconfig;
mod placement;
mod reconcile;
mod secure_file;

pub use error::{EndpointDeploymentsError, PlacementError};
pub use reconcile::{HoneytokenType, ReconcileRequest, reconcile_targets};
