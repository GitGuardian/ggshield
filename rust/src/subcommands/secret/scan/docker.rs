//! `ggshield secret scan docker`: scans a Docker image.

use std::time::Duration;

use clap::Args;
use gg_fs::locations::{Dir, Locations};

use crate::cli::CommandInfo;
use crate::config::{Config, Sources};
use crate::error::{Cause, Error};
use crate::scan_pipeline::{ApiScanner, Exclusions, Pipeline, Scanner, Summary, output_handlers};
use crate::services::Services;
use crate::subcommands::secret::scan::config::SecretScanArgs;
use crate::subcommands::secret::scan::docker_cli::save_image;
use crate::subcommands::secret::scan::docker_image::{DockerImage, DockerScan};
use crate::subcommands::secret::scan::layer_cache::{LayerCache, LayerCacheOutputHandler};
use crate::telemetry::{ScanOptions, Telemetry};
use crate::utils::temporary_directory::TemporaryDirectory;

/// Scan a Docker image after exporting its filesystem and manifest with the
/// `docker save` command.
#[derive(Debug, Default, Args)]
pub struct SecretScanDockerArgs {
    /// The image. ggshield tries to pull it if it is not available locally.
    #[arg(value_name = "NAME")]
    name: String,
    /// Timeout for Docker commands.
    #[arg(long, value_name = "SECONDS", default_value_t = 360)]
    docker_timeout: u32,
}

/// Saves the image of `args` with docker, scans it with the settings of
/// `secret_scan_args` and reports the secrets found, as the run `command`. Pulls the
/// image first if it is not on the machine. A layer without secrets is not scanned
/// again until the secrets engine changes.
///
/// Returns the summary of the scan. Fails with all scan failures if some content
/// could not be scanned and no secret was found.
pub fn run(
    args: SecretScanDockerArgs,
    secret_scan_args: SecretScanArgs,
    sources: &Sources,
    config: Config,
    services: &Services,
    command: CommandInfo,
) -> Result<Summary, Error> {
    let secret_scan_config = secret_scan_args.into_config(sources, config)?;
    let exclusions = Exclusions::new(secret_scan_config.ignored_paths.iter().map(String::as_str))?;
    services.require_token(&secret_scan_config.global)?;

    let directory = TemporaryDirectory::new("tmp_ggshield_")?;
    let archive = directory.path().join("archive.tar");
    let timeout = Duration::from_secs(args.docker_timeout.into());
    save_image(
        &args.name,
        &archive,
        timeout,
        directory.interrupt(),
        &services.ui,
    )?;

    let telemetry = Telemetry::new(&command, &secret_scan_config.global)
        .with_scan_options(ScanOptions::from(&secret_scan_config));
    let required_scopes = secret_scan_config.required_token_scopes();
    let api_client = services
        .api_client(&secret_scan_config.global, &telemetry)
        .scopes(&required_scopes)
        .check()?;
    let engine_version = api_client
        .check
        .secrets_engine_version
        .as_deref()
        .ok_or_else(|| {
            Cause::Failed("GitGuardian did not give the version of its secrets engine".into())
        })?;
    let layer_cache = LayerCache::load(&Locations::current().dir(Dir::Cache)?, engine_version);
    let scanner = ApiScanner::new(api_client, &secret_scan_config);

    let image = DockerImage::open(&archive)?;
    let input = DockerScan::new(
        image,
        exclusions,
        &layer_cache,
        directory.path(),
        scanner.limits().maximum_document_size,
    );
    let output_handlers = (
        LayerCacheOutputHandler::new(layer_cache),
        output_handlers(&secret_scan_config, command.id, &input, &services.ui),
    );
    services.ui.heading("Scanning Docker config");
    Pipeline::new(None).run(&Scanner::Api(scanner), input, output_handlers)
}
