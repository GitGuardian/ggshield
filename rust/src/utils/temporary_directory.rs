//! A temporary directory that does not outlive an interrupted command.

#[cfg(unix)]
use std::env;
#[cfg(unix)]
use std::fs::DirBuilder;
use std::fs::remove_dir_all;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
#[cfg(unix)]
use std::path::absolute;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{sleep, spawn};
use std::time::Duration;

use tracing::warn;

use crate::error::{Cause, Error};
use crate::exit_code::ExitCode;
use crate::utils::interrupt::CatchInterrupt;
#[cfg(unix)]
use crate::utils::random_string;

/// How often Ctrl-C is checked, and how long to wait before another try to remove the
/// directory.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// How many times the removal is tried. On Windows, it fails as long as another
/// process, such as docker, has a file of the directory open.
const REMOVAL_ATTEMPTS: usize = 20;

/// A directory that only the current user can access. It is removed with its contents
/// when this is dropped, and on Ctrl-C, which then ends the process with
/// [`ExitCode::Aborted`], whatever the other threads wait for.
pub struct TemporaryDirectory {
    path: PathBuf,
    /// Whether Ctrl-C still has to remove the directory.
    is_watched: Arc<Mutex<bool>>,
    interrupt: CatchInterrupt,
}

impl TemporaryDirectory {
    /// Creates a directory whose name starts with `prefix`, where Python's `tempfile`
    /// does: on Unix in the directory of `TMPDIR`, `TEMP` or `TMP`.
    pub fn new(prefix: &str) -> Result<Self, Error> {
        let interrupt = CatchInterrupt::new();
        let path = create(prefix)?;
        let is_watched = Arc::new(Mutex::new(true));
        spawn({
            let path = path.clone();
            let is_watched = Arc::clone(&is_watched);
            move || exit_on_interrupt(&path, &is_watched)
        });
        Ok(Self {
            path,
            is_watched,
            interrupt,
        })
    }

    /// Returns the path of the directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns what tells whether Ctrl-C was pressed.
    pub fn interrupt(&self) -> &CatchInterrupt {
        &self.interrupt
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        // Waits for the end of the process if Ctrl-C is being handled.
        *self
            .is_watched
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = false;
        remove(&self.path);
    }
}

/// Removes the directory `path` and ends the process once Ctrl-C is pressed, unless
/// `is_watched` becomes false before.
fn exit_on_interrupt(path: &Path, is_watched: &Mutex<bool>) {
    loop {
        sleep(POLL_INTERVAL);
        let is_watched = is_watched.lock().unwrap_or_else(PoisonError::into_inner);
        if !*is_watched {
            return;
        }
        if CatchInterrupt::is_pending() {
            remove(path);
            // The first line break ends the line of a progress bar.
            eprintln!("\n{}", Cause::Aborted);
            exit(ExitCode::Aborted.into());
        }
    }
}

/// Removes the directory `path`.
fn remove(path: &Path) {
    for attempt in 1..=REMOVAL_ATTEMPTS {
        match remove_dir_all(path) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                if attempt == REMOVAL_ATTEMPTS {
                    warn!("{} could not be removed: {error}", path.display());
                } else {
                    sleep(POLL_INTERVAL);
                }
            }
            _ => return,
        }
    }
}

/// Creates a directory whose name starts with `prefix` and returns its path.
#[cfg(unix)]
fn create(prefix: &str) -> Result<PathBuf, Error> {
    const NAME_CHARACTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    let parent = ["TMPDIR", "TEMP", "TMP"]
        .into_iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .find(|directory| directory.is_dir())
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let name = format!("{prefix}{}", random_string(NAME_CHARACTERS, 12)?);
    let path = parent.join(name);
    absolute(&path)
        .and_then(|path| {
            DirBuilder::new().mode(0o700).create(&path)?;
            Ok(path)
        })
        .map_err(|error| {
            Cause::Failed(format!("cannot create {}: {error}", path.display()).into()).into()
        })
}

/// Creates a directory whose name starts with `prefix` and returns its path.
#[cfg(windows)]
fn create(prefix: &str) -> Result<PathBuf, Error> {
    Ok(gg_fs::temp::TempDir::new(prefix)?.into_path())
}
