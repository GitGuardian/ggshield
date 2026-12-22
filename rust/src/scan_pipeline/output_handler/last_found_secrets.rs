use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf, absolute};

use gg_fs::locations::project_root;
use gg_fs::{WriteOptions, read_to_string, write_with};
use serde::Deserialize;
use serde_json::{from_str, json};
use serde_yaml_ng::Mapping;
use tracing::warn;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{IgnoredMatch, IgnoredMatchEntry, OutputHandler, ScanEvent, Summary};

/// The name of the file that lists the secrets found by the last scan.
const LAST_FOUND_SECRETS_FILE: &str = ".cache_ggshield";

/// The content of `.cache_ggshield`.
#[derive(Debug, Default, Deserialize)]
pub struct LastFoundSecrets {
    /// The secrets found by the last scan.
    #[serde(default, rename = "last_found_secrets")]
    pub secrets: Vec<IgnoredMatchEntry>,
    /// The other keys of the file.
    #[serde(flatten)]
    pub unknown_keys: Mapping,
}

impl LastFoundSecrets {
    /// Reads `.cache_ggshield` in the current directory. A file that is missing, empty
    /// or not a regular file, or that the user may not read, holds no secrets.
    pub fn read() -> Result<Self, Error> {
        if !Path::new(LAST_FOUND_SECRETS_FILE).is_file() {
            return Ok(Self::default());
        }
        let text = match read_to_string(LAST_FOUND_SECRETS_FILE) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                warn!("the last found secrets could not be read: {error}");
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
        };
        if text.is_empty() {
            return Ok(Self::default());
        }
        from_str(&text).map_err(|source| {
            Cause::InvalidJson {
                path: PathBuf::from(LAST_FOUND_SECRETS_FILE),
                source,
            }
            .into()
        })
    }
}

/// Lists the secrets found by a scan in `.cache_ggshield`, each hash once. A scan
/// without secrets leaves the file unchanged, and a failed write is logged only.
///
/// A `.cache_ggshield` that an earlier scan wrote in the current directory is added to
/// `.gitignore`. A file written for the first time is not.
pub struct LastFoundSecretsOutputHandler {
    /// The directory where `.cache_ggshield` is written. Empty for the current directory.
    directory: PathBuf,
    /// The secrets found so far.
    found_secrets: Vec<IgnoredMatch>,
}

impl LastFoundSecretsOutputHandler {
    /// Returns the handler that writes `.cache_ggshield` in `directory`. An empty path
    /// is the current directory.
    pub fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_path_buf(),
            found_secrets: Vec::new(),
        }
    }
}

impl OutputHandler for LastFoundSecretsOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        if let ScanEvent::Scanned(scanned) = event {
            let filename = &scanned.origin.name;
            self.found_secrets
                .extend(scanned.secrets.iter().map(|secret| IgnoredMatch {
                    name: Some(format!("{} - {filename}", secret.detector_display_name)),
                    value: secret.ignore_sha(),
                }));
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        add_earlier_file_to_gitignore();
        let mut found_secrets = self.found_secrets;
        let mut ignore_shas = HashSet::new();
        found_secrets.retain(|found| ignore_shas.insert(found.value.clone()));
        if found_secrets.is_empty() {
            return Ok(());
        }
        let content = json!({ "last_found_secrets": found_secrets });
        let options = WriteOptions {
            durable: false,
            ..WriteOptions::private()
        };
        let path = self.directory.join(LAST_FOUND_SECRETS_FILE);
        if let Err(error) = write_with(&path, content.to_string(), &options) {
            warn!("the last found secrets could not be saved: {error}");
        }
        Ok(())
    }
}

/// Adds a `.cache_ggshield` that an earlier scan wrote to `.gitignore`, and leaves
/// the file itself unchanged. A failed write is logged only.
pub struct ReadOnlyLastFoundSecretsOutputHandler;

impl OutputHandler for ReadOnlyLastFoundSecretsOutputHandler {
    fn on_event(&mut self, _event: &ScanEvent) -> Result<(), Error> {
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        add_earlier_file_to_gitignore();
        Ok(())
    }
}

/// Adds `.cache_ggshield` to `.gitignore` if an earlier scan wrote it. A failed
/// write is logged only.
pub fn add_earlier_file_to_gitignore() {
    if Path::new(LAST_FOUND_SECRETS_FILE).is_file()
        && let Err(error) = add_to_gitignore()
    {
        warn!("the last found secrets could not be added to the .gitignore: {error}");
    }
}

/// Adds `.cache_ggshield` to the `.gitignore` of the repository in the current
/// directory, unless a line of that file is already `.cache_ggshield`.
fn add_to_gitignore() -> gg_fs::Result<()> {
    let Ok(file) = absolute(LAST_FOUND_SECRETS_FILE) else {
        return Ok(());
    };
    let Some(root) = file.parent().and_then(project_root) else {
        return Ok(());
    };
    let gitignore = root.join(".gitignore");
    let mut content = match read_to_string(&gitignore) {
        Ok(content) => content,
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    if content
        .lines()
        .any(|line| line.trim() == LAST_FOUND_SECRETS_FILE)
    {
        return Ok(());
    }
    content.push_str(&format!(
        "\n# Added by ggshield\n{LAST_FOUND_SECRETS_FILE}\n"
    ));
    write_with(&gitignore, content, &WriteOptions::output())
}

#[cfg(test)]
mod tests {
    use std::env::{current_dir, set_current_dir};
    use std::fs::{create_dir_all, read_to_string as read_file, write as write_file};
    use std::path::Path;

    use serde_json::Value;
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::utils::test_utils::{exclusive, scanned, secret};

    fn write_files(root: &Path, files: &[(&str, &str)]) {
        for (name, content) in files {
            let path = root.join(name);
            create_dir_all(path.parent().expect("parent")).expect("directories");
            write_file(path, content).expect("write");
        }
    }

    fn in_directory<T>(directory: &Path, body: impl FnOnce() -> T) -> T {
        let _guard = exclusive();
        let previous = current_dir().expect("current directory");
        set_current_dir(directory).expect("enter the directory");
        let result = body();
        set_current_dir(previous).expect("leave the directory");
        result
    }

    /// GIVEN a directory in or out of a repository, with or without a `.gitignore`
    /// WHEN `.cache_ggshield` is added to the `.gitignore`
    /// THEN it is appended once in a repository that does not ignore it yet, and
    /// nothing is written otherwise.
    #[parameterized(
        new_gitignore = { true, None, Some("\n# Added by ggshield\n.cache_ggshield\n") },
        existing_gitignore = {
            true, Some("target/\n"), Some("target/\n\n# Added by ggshield\n.cache_ggshield\n")
        },
        already_ignored = { true, Some(".cache_ggshield\n"), Some(".cache_ggshield\n") },
        outside_a_repository = { false, None, None },
    )]
    fn the_last_found_secrets_are_added_to_the_gitignore_once(
        repository: bool,
        gitignore: Option<&str>,
        expected: Option<&str>,
    ) {
        let root = tempdir().expect("tempdir");
        if repository {
            create_dir_all(root.path().join(".git")).expect("repository");
        }
        if let Some(content) = gitignore {
            write_files(root.path(), &[(".gitignore", content)]);
        }

        in_directory(root.path(), add_to_gitignore).expect("gitignore");

        let content = read_file(root.path().join(".gitignore")).ok();
        assert_eq!(content.as_deref(), expected);
    }

    /// GIVEN a repository, with or without a `.cache_ggshield` of an earlier scan
    /// WHEN a scan with a secret finishes
    /// THEN only an earlier file is added to the `.gitignore`.
    #[parameterized(
        earlier_file = { true, Some("\n# Added by ggshield\n.cache_ggshield\n") },
        first_file = { false, None },
    )]
    fn only_an_earlier_file_is_added_to_the_gitignore(earlier: bool, expected: Option<&str>) {
        let root = tempdir().expect("tempdir");
        create_dir_all(root.path().join(".git")).expect("repository");
        if earlier {
            write_files(root.path(), &[(LAST_FOUND_SECRETS_FILE, "{}")]);
        }
        let mut handler = LastFoundSecretsOutputHandler::new(Path::new(""));
        let scanned = scanned("doc-1", vec![secret("AWS Keys", "a1")]);
        handler
            .on_event(&ScanEvent::Scanned(scanned))
            .expect("event");

        in_directory(root.path(), || handler.process_scan(&Summary::default())).expect("finished");

        let content = read_file(root.path().join(".gitignore")).ok();
        assert_eq!(content.as_deref(), expected);
    }

    /// GIVEN a repository, with or without a `.cache_ggshield` of an earlier scan
    /// WHEN a scan with a secret finishes with the handler that does not write it
    /// THEN only an earlier file is added to the `.gitignore`, and the file is
    /// unchanged.
    #[parameterized(
        earlier_file = { Some("{}"), Some("\n# Added by ggshield\n.cache_ggshield\n") },
        no_file = { None, None },
    )]
    fn the_read_only_handler_only_ignores_an_earlier_file(
        earlier: Option<&str>,
        expected: Option<&str>,
    ) {
        let root = tempdir().expect("tempdir");
        create_dir_all(root.path().join(".git")).expect("repository");
        if let Some(content) = earlier {
            write_files(root.path(), &[(LAST_FOUND_SECRETS_FILE, content)]);
        }
        let mut handler = ReadOnlyLastFoundSecretsOutputHandler;
        let scanned = scanned("doc-1", vec![secret("AWS Keys", "a1")]);
        handler
            .on_event(&ScanEvent::Scanned(scanned))
            .expect("event");

        in_directory(root.path(), || handler.process_scan(&Summary::default())).expect("finished");

        let gitignore = read_file(root.path().join(".gitignore")).ok();
        assert_eq!(gitignore.as_deref(), expected);
        let last_found_secrets = read_file(root.path().join(LAST_FOUND_SECRETS_FILE)).ok();
        assert_eq!(last_found_secrets.as_deref(), earlier);
    }

    /// GIVEN scanned documents with secrets, two of them with the same hash, or none
    /// WHEN the handler finishes
    /// THEN each hash is listed once with its detector and its first document, in
    /// the order found, and no file is written without secrets.
    #[parameterized(
        found_secrets = {
            &[("AWS Keys", "doc-1", "a1"), ("AWS Keys", "doc-2", "a1"), ("Slack", "doc-1", "b2")],
            &[("AWS Keys - doc-1", "a1"), ("Slack - doc-1", "b2")]
        },
        no_secrets = { &[], &[] },
    )]
    fn each_last_found_secret_is_written_once(
        found: &[(&str, &str, &str)],
        expected: &[(&str, &str)],
    ) {
        let root = tempdir().expect("tempdir");
        let mut handler = LastFoundSecretsOutputHandler::new(Path::new(""));
        for (detector, document, value) in found {
            let scanned = scanned(document, vec![secret(detector, value)]);
            handler
                .on_event(&ScanEvent::Scanned(scanned))
                .expect("event");
        }

        in_directory(root.path(), || handler.process_scan(&Summary::default())).expect("finished");

        let content = read_file(root.path().join(LAST_FOUND_SECRETS_FILE)).ok();
        let written: Option<Value> =
            content.map(|content| serde_json::from_str(&content).expect("JSON"));
        let entries: Vec<Value> = expected
            .iter()
            .map(|(name, value)| json!({"name": name, "match": secret("", value).ignore_sha()}))
            .collect();
        let expected = (!entries.is_empty()).then(|| json!({ "last_found_secrets": entries }));
        assert_eq!(written, expected);
    }
}
