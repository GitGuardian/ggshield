use std::fs::write;
use std::sync::{Mutex, MutexGuard};

use clap::{Args, Command, FromArgMatches};
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_client::Error as ClientError;
use tempfile::tempdir;

use crate::cli::GlobalOptions;
use crate::config::{Config, Sources};
use crate::scan_pipeline::{
    ExtendedMatch, IgnoreKind, IgnoreReason, Origin, ReportScan, Scanned, Secret, SecretScanConfig,
};
use crate::subcommands::secret::scan::config::SecretScanArgs;

static PROCESS_STATE: Mutex<()> = Mutex::new(());

pub fn exclusive() -> MutexGuard<'static, ()> {
    PROCESS_STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Returns the secret scan config of the config file `yaml` and the command-line
/// `arguments`.
pub fn secret_config(yaml: &str, arguments: &[&str]) -> SecretScanConfig {
    let _guard = exclusive();
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join(".gitguardian.yaml");
    write(&path, yaml).expect("write");
    let command = GlobalOptions::augment_args(Command::new("ggshield"))
        .subcommand(SecretScanArgs::augment_args(Command::new("scan")));
    let config_path = path.to_str().expect("utf-8 path");
    let matches = command
        .try_get_matches_from(
            ["ggshield", "--config-path", config_path, "scan"]
                .iter()
                .chain(arguments),
        )
        .expect("arguments");
    let (_, scan_matches) = matches.subcommand().expect("scan subcommand");
    let args = SecretScanArgs::from_arg_matches(scan_matches).expect("secret scan arguments");
    let sources = Sources::load(matches).expect("sources");
    let (global, _) = Config::load(&sources, None).expect("global config");
    args.into_config(&sources, global).expect("secret config")
}

/// Returns a secret of `detector` with one match of `value`. It is not known and
/// not ignored.
pub fn secret(detector: &str, value: &str) -> Secret {
    Secret {
        policy: "Secrets detection".to_string(),
        detector_display_name: detector.to_string(),
        matches: vec![ExtendedMatch::new("token".into(), value.into(), &[], None)],
        known_secret: false,
        ignore_reason: None,
        validity: None,
        incident_url: None,
        incident_details: None,
        documentation_url: None,
        vault: None,
    }
}

/// Returns a secret of `detector` with one match of `value`, ignored for a reason
/// of `kind`.
pub fn ignored_secret(detector: &str, value: &str, kind: IgnoreKind) -> Secret {
    Secret {
        ignore_reason: Some(IgnoreReason { kind, detail: None }),
        ..secret(detector, value)
    }
}

/// Returns the scan result of the scannable `name` with `secrets`.
pub fn scanned(name: &str, secrets: Vec<Secret>) -> Scanned {
    Scanned {
        origin: Origin {
            name: name.to_string(),
            path: None,
            on_disk: false,
            scan: ReportScan::Command,
            mode: None,
        },
        secrets,
        ignored_secrets: Vec::new(),
        cache_key: None,
    }
}

/// Returns the error of an API request that the API answered with `status` and the
/// body `detail`.
pub fn status_error(status: u16, detail: &str) -> ClientError {
    ClientError::Api(ApiError::Status {
        status: StatusCode::from_u16(status).expect("status"),
        detail: detail.to_string(),
    })
}
