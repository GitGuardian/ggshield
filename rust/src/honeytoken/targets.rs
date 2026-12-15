//! The users of this machine that honeytokens are planted for.

use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::CString;
use std::fs::canonicalize;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use gg_fs::locations::{Dir, Locations};
use gg_machine_info::{Hostname, MachineId, User};
use gitguardian_api::api::v1::endpoint_deployment::MachineInfo;

use crate::error::{Cause, Error};
use crate::honeytoken::error::UnknownUser;
use crate::honeytoken::secure_file::Ownership;

/// The directories under which homes of people, rather than of services, are.
const USER_HOME_ROOTS: [&str; 7] = [
    "/home",
    "/Users",
    "/usr/home",
    "/var/home",
    "/export/home",
    "/u",
    "/srv/home",
];

/// Whether the process runs as root, on Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    User,
    Root,
}

impl Privilege {
    /// Returns the privilege of the current process. Windows has no root.
    pub fn current() -> Self {
        if cfg!(unix) && User::is_current_privileged() {
            Self::Root
        } else {
            Self::User
        }
    }
}

/// A user that honeytokens are planted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The name of the user, as sent to the API.
    pub username: String,
    /// The home directory of the user, under which the files are written.
    pub home: PathBuf,
    /// The user id, known when the user comes from the user database.
    pub uid: Option<u32>,
}

impl Target {
    /// Returns who the files written for the target must belong to: `None`
    /// unless the process runs as root.
    pub fn ownership(&self, privilege: Privilege) -> Option<Ownership> {
        match privilege {
            Privilege::Root => Some(Ownership { uid: self.uid }),
            Privilege::User => None,
        }
    }

    /// Returns the machine and the user that the deployments of the target are
    /// for. When the operating system gives no hostname, it is `unknown`. When
    /// the machine id can be neither read nor stored, a random one is sent, as
    /// Python does.
    pub fn machine_info(&self) -> MachineInfo {
        MachineInfo {
            machine_id: MachineId::current().to_string(),
            username: self.username.clone(),
            hostname: Hostname::current()
                .map_or_else(|| "unknown".to_owned(), |hostname| hostname.to_string()),
        }
    }
}

/// Returns the users to plant honeytokens for.
///
/// With `user_dir`, the target is the user `user`, or the current user, at that
/// home. With `user` alone, it is that user of the user database. As root on
/// Unix, the targets are the users whose home looks like the home of a person.
/// Otherwise, the target is the current user.
pub fn resolve_targets(user: Option<&str>, user_dir: Option<&Path>) -> Result<Vec<Target>, Error> {
    if let Some(home) = user_dir {
        // The user id lets a run as root hand the files to the user. A name absent
        // from the user database is accepted without one.
        let uid = user.and_then(User::from_name).and_then(|found| found.uid);
        let username = user.map_or_else(User::current_name, str::to_owned);
        return Ok(vec![Target {
            username,
            home: home.to_owned(),
            uid,
        }]);
    }
    if let Some(name) = user {
        let unknown_user = || {
            Error::from(Cause::InvalidSetting(Box::new(UnknownUser(
                name.to_owned(),
            ))))
        };
        let found = User::from_name(name).ok_or_else(unknown_user)?;
        let home = found.home.ok_or_else(unknown_user)?;
        return Ok(vec![Target {
            username: name.to_owned(),
            home,
            uid: found.uid,
        }]);
    }
    if Privilege::current() == Privilege::Root {
        return Ok(user_homes());
    }
    Ok(vec![Target {
        username: User::current_name(),
        home: Locations::current().dir(Dir::Home)?,
        uid: None,
    }])
}

/// Returns the users whose home looks like the home of a person, sorted by name.
fn user_homes() -> Vec<Target> {
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for user in User::all() {
        let (Some(name), Some(home), Some(uid)) = (user.name, user.home, user.uid) else {
            continue;
        };
        if !home.is_dir() || !is_readable(&home) {
            continue;
        }
        // Root, a home under a usual root of user homes, or a user id from 500 with
        // a login shell. A home seen before under another path is left out.
        let shell = user.shell.unwrap_or_default();
        let keep =
            uid == 0 || is_under_user_home_root(&home) || (uid >= 500 && is_login_shell(&shell));
        if !keep || !seen.insert(canonicalize(&home).unwrap_or_else(|_| home.clone())) {
            continue;
        }
        targets.push(Target {
            username: name,
            home,
            uid: Some(uid),
        });
    }
    targets
        .sort_by(|left, right| (&left.username, &left.home).cmp(&(&right.username, &right.home)));
    targets
}

fn is_under_user_home_root(home: &Path) -> bool {
    USER_HOME_ROOTS.iter().any(|root| home.starts_with(root))
}

fn is_login_shell(shell: &Path) -> bool {
    let shell = shell.to_string_lossy();
    !shell.is_empty()
        && !shell.ends_with("/nologin")
        && !shell.ends_with("/false")
        && shell != "/bin/sync"
}

#[cfg(unix)]
fn is_readable(path: &Path) -> bool {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: the path is NUL-terminated.
    unsafe { libc::access(path.as_ptr(), libc::R_OK) == 0 }
}

#[cfg(windows)]
fn is_readable(_path: &Path) -> bool {
    true
}
