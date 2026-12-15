//! Running a function as another user of the machine, from root.

use std::env::{remove_var, set_var};
use std::ffi::{CStr, CString};
use std::io::{self, PipeWriter, Read, Write, pipe};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use gg_machine_info::User;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{from_slice, to_vec};

/// The variables that would make the function of one user work on the files of
/// another user. The forked process drops them.
const PER_USER_ENV_VARS: [&str; 2] = ["GG_USER_HOME_DIR", "VIBE_HOME"];

/// The exit status of a forked process that could not switch to the user.
const SWITCH_FAILED: i32 = 2;

/// Why a function could not run as another user, or did not return.
#[derive(Debug, thiserror::Error)]
pub enum RunAsUserError {
    /// The user database has no entry for the user id.
    #[error("no user with uid {0}")]
    UnknownUser(u32),
    /// Forking, or switching to the user, failed.
    #[error("could not run as uid {uid}: {source}")]
    Switch { uid: u32, source: io::Error },
    /// The process running as the user ended without a result.
    #[error("the process running as uid {uid} ended without a result (status {status})")]
    Died { uid: u32, status: i32 },
    /// The function failed, with this message.
    #[error("{0}")]
    Failed(String),
}

/// Runs `function` as the user `uid` and returns its result.
///
/// `function` runs in a forked process that holds the user's id, group id and
/// groups, with `HOME`, `USER` and `LOGNAME` set to the user's and `home` as its
/// current directory, so that a symbolic link in the home cannot redirect a write
/// of root. The result comes back as JSON.
///
/// The process must have no other thread: the forked process runs code that is
/// not async-signal-safe, which another thread could have left holding a lock.
pub fn run_as_user<T, F>(uid: u32, home: &Path, function: F) -> Result<T, RunAsUserError>
where
    T: Serialize + DeserializeOwned,
    // The work must run inside the forked process, so the caller passes it as a
    // function rather than its result.
    F: FnOnce() -> Result<T, String>,
{
    let switch_error = |source| RunAsUserError::Switch { uid, source };
    let account = Account::from_uid(uid)?;
    let home_c = CString::new(home.as_os_str().as_bytes())
        .map_err(|error| switch_error(io::Error::other(error)))?;
    let (reader, writer) = pipe().map_err(switch_error)?;
    // SAFETY: the process has no other thread, as the documentation requires, so
    // the child can run Rust code until it exits.
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        return Err(switch_error(io::Error::last_os_error()));
    }
    if pid == 0 {
        drop(reader);
        let status = run_child(&account, home, &home_c, writer, function);
        // SAFETY: `_exit` ends the child without running the exit handlers of
        // the parent, such as flushing its buffers a second time.
        unsafe { libc::_exit(status) }
    }
    drop(writer);
    let mut output = Vec::new();
    let read = { reader }.read_to_end(&mut output);
    let status = wait(pid).map_err(switch_error)?;
    if status == SWITCH_FAILED && output.is_empty() {
        return Err(switch_error(io::Error::other("the user switch failed")));
    }
    if read.is_err() || output.is_empty() {
        return Err(RunAsUserError::Died { uid, status });
    }
    match from_slice::<Result<T, String>>(&output) {
        Ok(result) => result.map_err(RunAsUserError::Failed),
        Err(_) => Err(RunAsUserError::Died { uid, status }),
    }
}

/// The identity of a user, read from the user database.
struct Account {
    uid: u32,
    gid: u32,
    name: CString,
}

impl Account {
    /// Returns the account of `uid`, from the user database.
    fn from_uid(uid: u32) -> Result<Self, RunAsUserError> {
        let user = User::from_uid(uid).ok_or(RunAsUserError::UnknownUser(uid))?;
        let (Some(name), Some(gid)) = (user.name, user.gid) else {
            return Err(RunAsUserError::UnknownUser(uid));
        };
        let name = CString::new(name).map_err(|_| RunAsUserError::UnknownUser(uid))?;
        Ok(Self { uid, gid, name })
    }
}

/// Switches the forked process to `account`, runs `function` and writes its
/// result to `writer`. Returns the exit status of the process.
fn run_child<T, F>(
    account: &Account,
    home: &Path,
    home_c: &CStr,
    mut writer: PipeWriter,
    function: F,
) -> i32
where
    T: Serialize,
    F: FnOnce() -> Result<T, String>,
{
    if become_user(account, home, home_c).is_err() {
        return SWITCH_FAILED;
    }
    let result = function();
    let Ok(json) = to_vec(&result) else {
        return 1;
    };
    match writer.write_all(&json) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Drops the privileges of root for those of `account`: its groups, its group id,
/// then its user id. Sets the environment and the current directory of the user.
fn become_user(account: &Account, home: &Path, home_c: &CStr) -> io::Result<()> {
    let check = |code: libc::c_int| {
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // SAFETY: geteuid takes no argument and cannot fail.
    let current = unsafe { libc::geteuid() };
    // Only root can switch. A process already running as the user stays as is.
    if current == 0 || current != account.uid {
        // SAFETY: the name is a NUL-terminated string. The group id type differs
        // between platforms, hence the cast.
        check(unsafe { libc::initgroups(account.name.as_ptr(), account.gid as _) })?;
        // SAFETY: these calls take plain integers.
        check(unsafe { libc::setgid(account.gid) })?;
        check(unsafe { libc::setuid(account.uid) })?;
    }
    let name = account.name.to_string_lossy();
    // SAFETY: the forked process has a single thread, so no other thread reads
    // the environment while it changes.
    unsafe {
        for name in PER_USER_ENV_VARS {
            remove_var(name);
        }
        set_var("HOME", home);
        set_var("USER", name.as_ref());
        set_var("LOGNAME", name.as_ref());
    }
    // SAFETY: the path is a NUL-terminated string.
    check(unsafe { libc::chdir(home_c.as_ptr()) })
}

/// Waits for the process `pid` and returns its exit status, or 128 plus the
/// signal that ended it.
fn wait(pid: libc::pid_t) -> io::Result<i32> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is a valid pointer for waitpid to write to.
        if unsafe { libc::waitpid(pid, &mut status, 0) } != -1 {
            break;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else {
        Ok(128 + libc::WTERMSIG(status))
    }
}
