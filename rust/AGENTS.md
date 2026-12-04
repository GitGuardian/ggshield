# ggshield in Rust

This crate builds the `ggshield` executable of the standalone bundle. It runs the commands implemented in Rust and passes the other commands to the Python implementation, `ggshield-py`, which is next to it in the bundle.

## Code structure

### `main.rs`

`main` runs a command in these steps:

1. `dispatch` decides whether the command runs in Rust or in Python.
2. `main` parses the command line, loads `Sources`, gets the exit code policy of the command, and builds `Config` and `Services`.
3. The command runs and returns `Result<ExitCode, Error>`.
4. `main` prints the error, if any, and applies the exit code policy to the result.

Errors that occur before the command runs use `ExitCodePolicy::default()`. Errors are printed, with `ui::print_error`, and exit codes are decided in `main` only.

### `dispatch.rs`

A command runs in Rust if clap parses its arguments. Other arguments, including `--help` and options that the Rust command does not support, go to `ggshield-py`. The AI hook is recognized by its exact arguments before clap runs.

### `cli.rs`

`GGShield` and `Subcommand` define the command line. The command line of a command mirrors the Python one: nested subcommands, and options accepted where Python accepts them. Options that Python accepts on every level are `global = true`.

For each command, `Subcommand` provides `exit_code_policy(sources)` and `run(services, sources, config)`. A command is a function in a module under `subcommands/` whose path follows the command path, for example `subcommands::quota::run` for `ggshield quota`.

### `config/`

`Sources` reads the command line, the process environment, `.env`, the local config file and the global config file. A `Setting` lists where a value can come from. `Sources` returns a `ConfigParameter` with each value and its source, in order of precedence. An invalid value is an error that names its source.

Native commands accept version 2 config files only. `main` calls `Sources::check_versions` after `Sources::load`. The AI hook does not, because it reads the config files with its own loader, which also accepts version 1.

`Config` holds the settings that all commands use, such as the instance, the API key, the API timeout and the user agent. A command reads its own settings from `Sources`. A command has its own config type only when some of its settings come from more than the command line. Config types hold data only.

### `services.rs` and `tls.rs`

`Services` holds the HTTP agent, the credential store, the scan cache and the `Ui`. `main` creates them once from `Config`, and commands receive them.

`Services::api_client(config, scopes)` returns a client of the GitGuardian API for the instance of the config. It reads the token from the credential store, or uses `GITGUARDIAN_API_KEY`, checks the token and its scopes, and sets the retry policy and the user agent. It also returns the secrets engine version that the API reports. Commands that call the API use it instead of building a client themselves.

`tls.rs` builds the HTTP agent. It uses the platform verifier, plus the CA bundle of the config or, without one, the Mozilla roots. Connecting, and each read and write, fail after the API timeout.

### `ui.rs`

`Ui` prints messages on stderr, by verbosity, and creates a `Progress`. Code that tells the person something receives a `&Ui`. Code that receives none prints nothing, and returns what it has to say as data.

The result of a command is not a message. It goes to stdout or to the `--output` file, and is always written.

The `Ui` lives as long as the process. A `Progress` lives as long as a scan, in `ProgressOutputHandler`, and is removed from the terminal when it is dropped. The scan drops it before a report is written, and `main` prints an error after the command returned. So neither the result nor an error is printed while a bar is shown. A message can be, so messages are printed through the `Ui`.

`ui/progress.rs` holds everything about progress bars, and is the only user of the `indicatif` crate. The `Ui` holds the set of bars and prints each message through it, so a message appears above a bar.

### `error.rs` and `exit_code.rs`

`Error` holds a `Cause` and context lines. A cause describes what failed and does not name a command. Commands add context lines instead.

`exit_code.rs` contains the exit codes and how errors map to them. Its public items are `ExitCode` and `ExitCodePolicy`. `ExitCodePolicy::apply_to` returns the exit code of a command's result. The mapping from causes to exit codes is private to this module.

### `scan_pipeline/`

The scan commands share the pipeline. The pipeline does not deal with exit codes.

- `SecretScanConfig` holds the settings of a secret scan. `SecretScanArgs::into_config` builds it from the command line and `Sources`.
- `ScanInput` is the content a command scans. It returns scannables, each of which can be an error, their number if it is known, and metadata of the scan. `SCAN_TYPE` is the type of the scan in the reports.
- `Scanner` turns scannables into `ScanEvent`s. The first event, `Started`, holds what the reports show about the scanner, such as the version of the secrets engine. `Scanner` is an enum with one variant for each scanner. It has no variant yet. A scanner sets the ignore reason of each secret and leaves ignored secrets out of the secrets of a result, in `Scanned::ignored_secrets`, unless the config keeps all secrets. No other part of the pipeline decides whether a secret is ignored.
- `ScanCache` keeps results without secrets on disk while they are fresh. `Services` owns it. A command that caches results passes it to `Pipeline::new`.
- `Pipeline::new(result_cache)` returns the pipeline of a command. `Pipeline::run(scanner, input, output_handler)` passes the result cache to the scanner and stores each result without secrets and without ignored secrets in it, if the command gave one. It counts the secrets and the ignored secrets in the summary, passes each event to the output handler, and lets the handler finish. It does not know the output formats or the `Ui`. If no secret was found and some content could not be scanned, it returns all scan failures as an error and the handler does not finish, so no report is written.
- `Summary` is the outcome of a scan. It contains all errors. The command returns its result based on it.
- `OutputHandler` is the trait for reporting the events of a scan. A pair of handlers is a handler: each event goes to the first and then to the second, and they finish in that order. Pairs nest, so a scan can have any number of handlers without boxing. `ProgressOutputHandler` shows a message for skipped content, a verbose message for scanned content, and the progress bar, on the `Ui`. It is first in a pair, so that the bar is removed before a report is written.

### `subcommands/`

`subcommands/secret/scan/` contains `SecretScanArgs`, the options that the scan commands share.

`ai_hook` has its own config loading, error messages and mapping from errors to exit codes. It will be moved to the structure above last. Until then, do not change it. When a new `Cause` is added, add the match arms that its matches require, and nothing else.

## Tests

Tests cover logic that can be wrong. They do not reimplement the logic under test, repeat other tests, or test third-party crates. Parameterized cases use `yare`. Each test has a short GIVEN, WHEN, THEN docstring.

Tests that change environment variables or the current directory hold `test_support::exclusive()` and restore what they changed. `test_support::secret_config` builds a `SecretScanConfig` from a config file and command-line arguments.
