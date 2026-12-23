//! The docker command line.

use std::io::{self, Read, stderr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::thread::spawn;
use std::time::Duration;

use gg_fs::find_executable;
use regex::Regex;
use wait_timeout::ChildExt;

use crate::cli::usage_error;
use crate::error::{Cause, Error};
use crate::ui::Ui;
use crate::utils::interrupt::CatchInterrupt;

/// The tag at the end of an image name.
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r":[a-zA-Z0-9_][-.a-zA-Z0-9_]{0,127}$").expect("valid tag pattern")
});

/// What `docker save` prints when the image is not on the machine.
const MISSING_IMAGE_MESSAGES: [&str; 2] = ["No such image", "reference does not exist"];

/// Why a docker command did not succeed.
#[derive(Debug, thiserror::Error)]
enum DockerError {
    #[error("docker is not installed, or not in the PATH")]
    NotFound,
    #[error("cannot run docker")]
    Io(#[from] io::Error),
    #[error("Command \"{0}\" timed out")]
    TimedOut(String),
    /// The command failed. Holds what it printed on stderr, if that was read.
    #[error("Unable to save docker archive:\nError: {0}")]
    Failed(String),
    #[error("interrupted")]
    Interrupted,
}

impl From<DockerError> for Error {
    fn from(error: DockerError) -> Self {
        match error {
            DockerError::Interrupted => Cause::Aborted.into(),
            error => Cause::Failed(Box::new(error)).into(),
        }
    }
}

/// Saves the image `name` to the file `archive` with `docker save`. A name without a
/// tag stands for the tag `latest`. An image that is not on the machine is pulled
/// first. Each docker command runs for `timeout` at most.
///
/// Fails with a usage error if the image cannot be pulled, and with [`Cause::Aborted`]
/// if `interrupt` caught Ctrl-C.
pub fn save_image(
    name: &str,
    archive: &Path,
    timeout: Duration,
    interrupt: &CatchInterrupt,
    ui: &Ui,
) -> Result<(), Error> {
    let name = if TAG.is_match(name) {
        name.to_string()
    } else {
        format!("{name}:latest")
    };
    let archive = archive.display().to_string();
    let save = || {
        ui.info("Saving docker image...");
        run_docker(
            &["save", &name, "-o", &archive],
            Stdio::piped(),
            timeout,
            interrupt,
        )
    };
    match save() {
        Err(DockerError::Failed(message))
            if MISSING_IMAGE_MESSAGES
                .iter()
                .any(|missing| message.contains(missing)) =>
        {
            ui.info("need to download image first");
            pull_image(&name, timeout, interrupt)?;
            save()?;
        }
        result => result?,
    }
    ui.info("OK");
    Ok(())
}

/// Pulls the image `name`, for the platform of the machine or else for linux/amd64.
fn pull_image(name: &str, timeout: Duration, interrupt: &CatchInterrupt) -> Result<(), Error> {
    let pull = ["pull", name];
    let pull_amd64 = ["pull", name, "--platform=linux/amd64"];
    for arguments in [&pull[..], &pull_amd64[..]] {
        match run_docker(arguments, stderr().into(), timeout, interrupt) {
            Err(DockerError::Failed(_)) => {}
            result => return Ok(result?),
        }
    }
    Err(usage_error(
        &["secret", "scan", "docker"],
        format_args!("Image \"{name}\" not found"),
    ))
}

/// Runs docker with `arguments` for `timeout` at most, with its stdout sent to stderr.
fn run_docker(
    arguments: &[&str],
    error_output: Stdio,
    timeout: Duration,
    interrupt: &CatchInterrupt,
) -> Result<(), DockerError> {
    let docker = find_executable("docker").map_err(|_| DockerError::NotFound)?;
    let mut child = Command::new(docker)
        .args(arguments)
        // Stdout holds the report only.
        .stdout(stderr())
        .stderr(error_output)
        .spawn()?;
    // Read in a thread, so that a full pipe does not block docker.
    let messages = child.stderr.take().map(|mut pipe| {
        spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            String::from_utf8_lossy(&bytes).trim_end().to_string()
        })
    });
    let Some(status) = child.wait_timeout(timeout)? else {
        child.kill()?;
        child.wait()?;
        return Err(DockerError::TimedOut(format!(
            "docker {}",
            arguments.join(" ")
        )));
    };
    // Ctrl-C ends docker too, as it runs in the same terminal.
    if interrupt.interrupted() {
        return Err(DockerError::Interrupted);
    }
    if status.success() {
        return Ok(());
    }
    let message = messages.and_then(|messages| messages.join().ok());
    Err(DockerError::Failed(message.unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs::write;

    use tempfile::tempdir;
    use tracing::level_filters::LevelFilter;
    use yare::parameterized;

    use super::*;
    use crate::utils::test_utils::exclusive;

    #[cfg(unix)]
    const WAIT: &str = "exec sleep 20";
    #[cfg(windows)]
    const WAIT: &str = "ping -n 20 127.0.0.1 >nul";

    /// GIVEN a docker that saves the image, fails, has no such image or does not end
    /// WHEN an image is saved with a timeout of two seconds
    /// THEN the save succeeds, or fails with the reason.
    #[parameterized(
        saved = { "exit 0", None },
        failed = { "echo daemon is down>&2\nexit 1", Some("daemon is down") },
        missing = { "echo No such image>&2\nexit 1", Some("Image \"app:latest\" not found") },
        too_long = { WAIT, Some("timed out") },
    )]
    fn a_failed_save_gives_its_reason(script: &str, expected: Option<&str>) {
        let _guard = exclusive();
        let directory = tempdir().expect("tempdir");
        let path = env::var_os("PATH").expect("PATH");
        write_docker(directory.path(), script);
        let paths = [directory.path().to_path_buf()]
            .into_iter()
            .chain(env::split_paths(&path));
        // SAFETY: the guard keeps other tests from using the environment.
        unsafe { env::set_var("PATH", env::join_paths(paths).expect("PATH")) };

        let result = save_image(
            "app",
            &directory.path().join("archive.tar"),
            Duration::from_secs(2),
            &CatchInterrupt::new(),
            &Ui::new(LevelFilter::OFF),
        );

        // SAFETY: as above.
        unsafe { env::set_var("PATH", path) };
        match (result, expected) {
            (Ok(()), None) => {}
            (Err(error), Some(expected)) => {
                let message = error.to_string();
                assert!(message.contains(expected), "{message}");
            }
            (result, _) => panic!("unexpected result: {result:?}"),
        }
    }

    /// Writes a docker command that runs the lines of `script` to `directory`.
    #[cfg(unix)]
    fn write_docker(directory: &Path, script: &str) {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let path = directory.join("docker");
        write(&path, format!("#!/bin/sh\n{script}\n")).expect("write");
        set_permissions(&path, Permissions::from_mode(0o755)).expect("chmod");
    }

    /// Writes a docker command that runs the lines of `script` to `directory`.
    #[cfg(windows)]
    fn write_docker(directory: &Path, script: &str) {
        let script = script.replace('\n', "\r\n");
        write(
            directory.join("docker.cmd"),
            format!("@echo off\r\n{script}\r\n"),
        )
        .expect("write");
    }
}
