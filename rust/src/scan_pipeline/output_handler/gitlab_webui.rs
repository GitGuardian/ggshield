use indexmap::IndexSet;

use crate::error::Error;
use crate::output::{Output, pluralize};
use crate::scan_pipeline::output_handler::text::validity_text;
use crate::scan_pipeline::{
    OutputHandler, ScanEvent, Secret, SecretScanConfig, Summary, censor_string,
};

/// Writes the report of a scan as one line for the web UI of GitLab, which shows
/// only the lines of a hook that start with `GL-HOOK-ERR`. The line goes to stderr,
/// where GitLab reads it. It lists each secret once, censored, in the order they
/// were found. A scan without secrets writes an empty line.
pub struct GitLabWebUiOutputHandler {
    output: Output,
    ignore_known_secrets: bool,
    /// The secrets found so far, as the report shows them.
    secrets: IndexSet<String>,
}

impl GitLabWebUiOutputHandler {
    /// Returns the handler for the options of `secret_config`. Secrets are always
    /// censored.
    pub fn new(secret_config: &SecretScanConfig) -> Self {
        Self {
            output: Output::stderr(),
            ignore_known_secrets: secret_config.ignore_known_secrets,
            secrets: IndexSet::new(),
        }
    }

    /// Returns the report line, empty without secrets.
    fn report(&self) -> String {
        let count = self.secrets.len();
        if count == 0 {
            return String::new();
        }
        let incidents = pluralize(count, "incident", "incidents");
        let found = match self.ignore_known_secrets {
            true => format!("{count} new {incidents}"),
            false => format!("{count} {incidents}"),
        };
        let secrets: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        // One line, because the web IDE of GitLab shows a newline as `<br>`.
        format!(
            "GL-HOOK-ERR: ggshield found {found} in these changes: {}. The commit has been \
             rejected.",
            secrets.join(", ")
        )
    }
}

impl OutputHandler for GitLabWebUiOutputHandler {
    fn on_event(&mut self, event: &ScanEvent) -> Result<(), Error> {
        if let ScanEvent::Scanned(scanned) = event {
            self.secrets
                .extend(scanned.secrets.iter().map(format_secret));
        }
        Ok(())
    }

    fn process_scan(self, _summary: &Summary) -> Result<(), Error> {
        self.output.text(&self.report())
    }
}

/// Returns the detector, the validity and the censored matches of `secret`, such
/// as `PayPal OAuth2 Keys (Validity: Valid, id: "aa*******bb", secret: "cc******dd")`.
/// The line breaks of a match become spaces, so that the report stays on one line.
fn format_secret(secret: &Secret) -> String {
    let matches: Vec<String> = secret
        .matches
        .iter()
        .map(|found| {
            let censored = censor_string(&found.value).replace(['\r', '\n'], " ");
            format!("{}: \"{censored}\"", found.match_type)
        })
        .collect();
    let validity = secret.validity.as_ref().map_or("Unknown", validity_text);
    format!(
        "{} (Validity: {validity}, {})",
        secret.detector_display_name,
        matches.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_utils::{scanned, secret, secret_config};

    /// GIVEN two files with the same secret, and a file with another one
    /// WHEN the scan ends
    /// THEN the report line lists each secret once, in the order they were found.
    #[test]
    fn each_secret_is_listed_once_in_order() {
        let config = secret_config("version: 2\n", &[]);
        let mut handler = GitLabWebUiOutputHandler::new(&config);
        let first = || secret("Generic Password", "hunter2hunter2");
        let second = || secret("AWS Keys", "AKIA0000000000000000");

        for secrets in [vec![first()], vec![second()], vec![first()]] {
            handler
                .on_event(&ScanEvent::Scanned(scanned("file", secrets)))
                .expect("event");
        }

        assert_eq!(
            handler.report(),
            "GL-HOOK-ERR: ggshield found 2 incidents in these changes: Generic Password \
             (Validity: Unknown, token: \"hun********er2\"), AWS Keys (Validity: Unknown, \
             token: \"AKIA************0000\"). The commit has been rejected."
        );
    }

    /// GIVEN a secret whose match spans several lines
    /// WHEN the scan ends
    /// THEN the whole report is on one line.
    #[test]
    fn a_multiline_match_stays_on_one_line() {
        let config = secret_config("version: 2\n", &[]);
        let mut handler = GitLabWebUiOutputHandler::new(&config);
        let key = "-----BEGIN KEY-----\r\nMIIEabcdefghijkl\nmnopqrstuvwx\n-----END KEY-----";

        handler
            .on_event(&ScanEvent::Scanned(scanned(
                "file",
                vec![secret("Private Key", key)],
            )))
            .expect("event");

        let report = handler.report();
        assert!(!report.contains(['\r', '\n']), "{report}");
        assert!(
            report.ends_with("The commit has been rejected."),
            "{report}"
        );
    }
}
