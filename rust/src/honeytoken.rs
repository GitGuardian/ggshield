//! Honeytokens planted on this machine: the users they are planted for, their
//! entries in the files of each user, and their reconciliation with GitGuardian.

mod aws_profile;
mod error;
mod kubeconfig;
mod placement;
mod reconcile;
mod secure_file;
mod targets;

pub use error::{EndpointDeploymentsError, PlacementError};
pub use reconcile::{Counts, HoneytokenType, ReconcileRequest, reconcile};
pub use targets::{Privilege, Target, resolve_targets};
