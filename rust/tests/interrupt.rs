//! Ctrl-C during `secret scan repo`, with a `#!/bin/sh` stand-in for git that sends
//! the signal itself, so that no test depends on timing.
#![cfg(unix)]

use std::env::var;
use std::fs::{Permissions, create_dir, read_dir, set_permissions, write};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use tempfile::tempdir;
use yare::parameterized;

/// GIVEN the scan of a URL
/// WHEN Ctrl-C is pressed while git runs `step`, which fails
/// THEN the command reports the interruption, not the failure of git, and removes the
/// clone.
#[parameterized(
    during_the_clone = { "clone" },
    after_the_clone = { "rev-parse" },
)]
fn ctrl_c_aborts_the_scan_and_removes_the_clone(step: &str) {
    let root = tempdir().expect("tempdir");
    let [bin, temporary, home] = ["bin", "tmp", "home"].map(|name| root.path().join(name));
    for directory in [&bin, &temporary, &home] {
        create_dir(directory).expect("directory");
    }
    let git = bin.join("git");
    let script = format!(
        "#!/bin/sh\ncase \" $* \" in\n\
         *\" {step} \"*) kill -INT $PPID; exit 128 ;;\n\
         *version*) echo 'git version 2.50.0' ;;\nesac\n"
    );
    write(&git, script).expect("git");
    set_permissions(&git, Permissions::from_mode(0o755)).expect("executable");

    let output = Command::new(env!("CARGO_BIN_EXE_ggshield"))
        .args(["secret", "scan", "repo", "https://example.com/org/repo.git"])
        .current_dir(root.path())
        .env_clear()
        .env(
            "PATH",
            format!("{}:{}", bin.display(), var("PATH").expect("PATH")),
        )
        .env("HOME", &home)
        .env("TMPDIR", &temporary)
        .env("GITGUARDIAN_API_KEY", "fake")
        .output()
        .expect("run");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(stderr, "Aborted!\n");
    assert_eq!(read_dir(&temporary).expect("temporary").count(), 0);
}
