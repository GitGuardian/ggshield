use std::fs::write;
use std::sync::{Mutex, MutexGuard};

use clap::{Args, Command, FromArgMatches};
use tempfile::tempdir;

use crate::cli::GlobalOptions;
use crate::config::{Config, Sources};
use crate::scan_pipeline::SecretScanConfig;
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
    let command =
        SecretScanArgs::augment_args(GlobalOptions::augment_args(Command::new("ggshield")));
    let config_path = path.to_str().expect("utf-8 path");
    let matches = command
        .try_get_matches_from(
            ["ggshield", "--config-path", config_path]
                .iter()
                .chain(arguments),
        )
        .expect("arguments");
    let args = SecretScanArgs::from_arg_matches(&matches).expect("secret scan arguments");
    let sources = Sources::load(matches)
        .and_then(Sources::check_versions)
        .expect("sources");
    let global = Config::try_from(&sources).expect("global config");
    args.into_config(&sources, global).expect("secret config")
}
