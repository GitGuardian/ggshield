//! Junie's own logs, which can hold a tool output or the model's answer.
//!
//! Each Junie process appends to `<junie home>/logs/log-<start>-pid-<pid>.log`
//! and never rewrites a line, so a value is masked in place. A log rolled over
//! at 10 MB is gzipped and left as it is.

use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::subcommands::secret::scan::ai_hook::session_redact::{
    Format, open_inside, redact_range,
};

/// A log last written longer before the helper started cannot hold the values
/// of the event, which Junie logged just before the hook ran.
pub(super) const RECENT: Duration = Duration::from_secs(10 * 60);

/// Masks the needles in the logs written since `since` in the Junie home whose
/// sessions folder is `sessions`.
pub(super) fn redact(sessions: &Path, needles: &[String], since: SystemTime) {
    let Some(folder) = sessions.parent().map(|home| home.join("logs")) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&folder) else {
        return;
    };
    for path in entries.filter_map(|entry| Some(entry.ok()?.path())) {
        let is_log = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("log-") && name.ends_with(".log"));
        let recent = std::fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| modified >= since);
        if is_log
            && recent
            && let Ok(file) = open_inside(&path, &folder)
        {
            let _ = redact_range(&file, 0, needles, Format::Log);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::subcommands::secret::scan::ai_hook::session_redact::needles;
    use std::fs;

    const VALUE: &str = "ghp_FakeValue0123456789abcdefABCDEF\"q";

    /// GIVEN Junie logs holding the value raw, JSON-escaped and on a line still
    /// being written, a gzipped log, a file of another name and a log that is a
    /// link to a file outside
    /// WHEN the helper redacts the logs
    /// THEN the value becomes stars of the same length in the complete lines of
    /// the logs, and the unfinished line and the other files are left alone.
    #[test]
    fn masks_the_value_in_junie_logs() {
        let home = tempfile::tempdir().expect("tempdir");
        let sessions = home.path().join("sessions");
        let logs = home.path().join("logs");
        fs::create_dir_all(&sessions).expect("mkdir");
        fs::create_dir_all(&logs).expect("mkdir");
        let escaped = VALUE.replace('"', "\\\"");
        let log = format!(
            "2026-12-21 10:45:40.123 [main] INFO  c.i.m.l.m.c.l.s.responses - DB_PASSWORD={VALUE}\n\
             2026-12-21 10:45:41.456 [io-1] INFO  c.i.m.l.m.Hooks - {{\"output\":\"{escaped}\"}}\n\
             2026-12-21 10:45:42.789 [io-2] INFO  c.i.m.l.m.Hooks - partial {VALUE}"
        );
        let current = logs.join("log-2026-12-21_104536-pid-3019467.log");
        let launcher = logs.join("log-2026-12-21_104533-pid-3019247.log");
        fs::write(&current, &log).expect("write");
        fs::write(&launcher, format!("DB_PASSWORD={VALUE}\n")).expect("write");
        let untouched = format!("DB_PASSWORD={VALUE}\n");
        let gzipped = logs.join("log-2026-12-21_104536-pid-3019467.log.1.gz");
        let other = logs.join("notes.txt");
        let outside = home.path().join("outside.log");
        for path in [&gzipped, &other, &outside] {
            fs::write(path, &untouched).expect("write");
        }
        std::os::unix::fs::symlink(&outside, logs.join("log-link.log")).expect("symlink");

        redact(&sessions, &needles(&[VALUE.into()]), SystemTime::UNIX_EPOCH);

        let redacted = fs::read_to_string(&current).expect("read");
        assert_eq!(redacted.len(), log.len());
        let (complete, partial) = redacted.rsplit_once('\n').expect("lines");
        assert!(!complete.contains("FakeValue"), "{complete}");
        assert!(complete.contains("DB_PASSWORD=*****"), "{complete}");
        assert!(partial.ends_with(&format!("partial {VALUE}")), "{partial}");
        let launcher = fs::read_to_string(&launcher).expect("read");
        assert_eq!(launcher.len(), untouched.len());
        assert!(!launcher.contains("FakeValue"), "{launcher}");
        for path in [&gzipped, &other, &outside] {
            assert_eq!(fs::read_to_string(path).expect("read"), untouched);
        }
    }

    /// GIVEN a Junie log holding the value, last written before `since`
    /// WHEN the helper redacts the logs
    /// THEN it is left alone.
    #[test]
    fn skips_logs_written_before_the_event() {
        let home = tempfile::tempdir().expect("tempdir");
        let logs = home.path().join("logs");
        fs::create_dir_all(&logs).expect("mkdir");
        let log = logs.join("log-2026-11-30_155524-pid-1358934.log");
        let content = format!("DB_PASSWORD={VALUE}\n");
        fs::write(&log, &content).expect("write");
        let since = SystemTime::now() + Duration::from_secs(60);

        redact(
            &home.path().join("sessions"),
            &needles(&[VALUE.into()]),
            since,
        );

        assert_eq!(fs::read_to_string(&log).expect("read"), content);
    }

    /// GIVEN a sessions folder whose Junie home has no logs folder
    /// WHEN the helper redacts the logs
    /// THEN it does nothing.
    #[test]
    fn skips_a_home_without_logs() {
        let home = tempfile::tempdir().expect("tempdir");
        redact(
            &home.path().join("sessions"),
            &needles(&[VALUE.into()]),
            SystemTime::UNIX_EPOCH,
        );
        assert!(!home.path().join("logs").exists());
    }
}
