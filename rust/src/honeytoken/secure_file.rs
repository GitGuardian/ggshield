//! The files of a placement directory, such as `~/.aws`. On Unix, every operation
//! goes through a handle on the directory that does not follow symbolic links, so
//! that the owner of a home directory cannot redirect a run as root to another
//! file. The directory is locked while the handle is open.

#[cfg_attr(unix, path = "secure_file/unix.rs")]
#[cfg_attr(windows, path = "secure_file/windows.rs")]
mod imp;

pub use imp::PlacementDir;

use crate::machine_users::{Privilege, Target};

/// The largest file, in bytes, that is read. A real credentials file or
/// kubeconfig is a few KiB.
const MAX_FILE_SIZE: u64 = 8 * 1024 * 1024;

/// Who a written file and its directory must belong to, for a run as root.
#[derive(Debug, Clone, Copy)]
pub struct Ownership {
    /// The user id. `None` stands for the owner of the placement directory.
    // Ownership does not apply on Windows, so nothing reads it there.
    #[cfg_attr(windows, allow(dead_code))]
    pub uid: Option<u32>,
}

impl Ownership {
    /// Returns who the files written for `target` must belong to: `None` unless
    /// the process runs as root.
    pub fn from_target(target: &Target, privilege: Privilege) -> Option<Self> {
        match privilege {
            Privilege::Root => Some(Self { uid: target.uid }),
            Privilege::User => None,
        }
    }
}
