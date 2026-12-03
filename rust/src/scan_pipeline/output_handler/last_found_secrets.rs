use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, absolute};

use gg_fs::locations::project_root;
use gg_fs::{WriteOptions, read_to_string, write_with};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde_json::json;

use crate::error::Error;
use crate::scan_pipeline::{IgnoredMatch, OutputHandler, ScanEvent, Summary};

/// The file in the current directory that lists the secrets found by the last scan.
const LAST_FOUND_SECRETS_PATH: &str = ".cache_ggshield";

/// Lists the secrets found by a scan in `.cache_ggshield`, each hash once, and adds
/// that file to `.gitignore`. A scan without secrets leaves the file unchanged, and
/// a failed write is ignored.
#[derive(Default)]
pub struct LastFoundSecretsOutputHandler {
    /// The secrets found so far.
    found_secrets: Vec<IgnoredMatch>,
}

impl OutputHandler for LastFoundSecretsOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        if let ScanEvent::Scanned(scanned) = event {
            let filename = scanned.origin.filename();
            self.found_secrets
                .extend(scanned.secrets.iter().map(|secret| IgnoredMatch {
                    name: Some(format!("{} - {filename}", secret.detector_display_name)),
                    value: secret.ignore_sha(),
                }));
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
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
        let result = write_with(LAST_FOUND_SECRETS_PATH, content.to_string(), &options)
            .and_then(|()| add_to_gitignore());
        if let Err(_error) = result {
            // TODO: log
        }
        Ok(())
    }
}

/// Adds `.cache_ggshield` to the `.gitignore` of the repository in the current
/// directory, unless git already ignores it.
fn add_to_gitignore() -> gg_fs::Result<()> {
    let Ok(file) = absolute(LAST_FOUND_SECRETS_PATH) else {
        return Ok(());
    };
    let Some(root) = file.parent().and_then(project_root) else {
        return Ok(());
    };
    if is_gitignored(&root, &file) {
        return Ok(());
    }
    let gitignore = root.join(".gitignore");
    let mut content = match read_to_string(&gitignore) {
        Ok(content) => content,
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    if content
        .lines()
        .any(|line| line.trim() == LAST_FOUND_SECRETS_PATH)
    {
        return Ok(());
    }
    content.push_str(&format!(
        "\n# Added by ggshield\n{LAST_FOUND_SECRETS_PATH}\n"
    ));
    write_with(&gitignore, content, &WriteOptions::output())
}

/// Returns whether git ignores `file` in the repository at `root`.
fn is_gitignored(root: &Path, file: &Path) -> bool {
    let mut matchers: Vec<Gitignore> = file
        .ancestors()
        .skip(1)
        .take_while(|directory| directory.starts_with(root))
        .map(|directory| Gitignore::new(directory.join(".gitignore")).0)
        .collect();
    let mut exclude = GitignoreBuilder::new(root);
    let _ = exclude.add(root.join(".git").join("info").join("exclude"));
    matchers.push(exclude.build().unwrap_or_else(|_| Gitignore::empty()));
    matchers.push(GitignoreBuilder::new(root).build_global().0);
    matchers
        .iter()
        .map(|matcher| matcher.matched_path_or_any_parents(file, false))
        .find(|found| !found.is_none())
        .is_some_and(|found| found.is_ignore())
}

#[cfg(test)]
mod tests {
    use std::env::{current_dir, set_current_dir};
    use std::fs::{create_dir_all, read_to_string as read_file, write as write_file};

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

    /// GIVEN the ignore files of a repository
    /// WHEN it is checked whether git ignores a file
    /// THEN the ignore file nearest to the file decides, then the excludes of the
    /// repository.
    #[parameterized(
        no_ignore_file = { &[], ".cache_ggshield", false },
        listed_at_the_root = { &[(".gitignore", ".cache_ggshield\n")], ".cache_ggshield", true },
        listed_in_a_parent_directory = {
            &[(".gitignore", ".cache_ggshield\n")], "sub/.cache_ggshield", true
        },
        negated_in_its_directory = {
            &[(".gitignore", ".cache_ggshield\n"), ("sub/.gitignore", "!.cache_ggshield\n")],
            "sub/.cache_ggshield",
            false
        },
        in_an_ignored_directory = { &[(".gitignore", "sub/\n")], "sub/.cache_ggshield", true },
        excluded_by_the_repository = {
            &[(".git/info/exclude", ".cache_ggshield\n")], ".cache_ggshield", true
        },
    )]
    fn the_nearest_ignore_file_decides(files: &[(&str, &str)], file: &str, expected: bool) {
        let root = tempdir().expect("tempdir");
        write_files(root.path(), files);

        let ignored = is_gitignored(root.path(), &root.path().join(file));

        assert_eq!(ignored, expected);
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
        let mut handler = LastFoundSecretsOutputHandler::default();
        for (detector, document, value) in found {
            let scanned = scanned(document, vec![secret(detector, value)]);
            handler
                .on_event(&ScanEvent::Scanned(scanned))
                .expect("event");
        }

        in_directory(root.path(), || handler.process_scan(&Summary::default())).expect("finished");

        let content = read_file(root.path().join(LAST_FOUND_SECRETS_PATH)).ok();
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
