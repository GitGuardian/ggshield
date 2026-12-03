# ggshield in Rust

This crate builds the `ggshield` executable of the standalone bundle. It runs the commands implemented in Rust and passes the other commands to the Python implementation, `ggshield-py`, which is next to it in the bundle.

## Code structure

### `main.rs`

`main` runs a command in these steps:

1. `dispatch` decides whether the command runs in Rust or in Python.
2. `main` parses the command line, loads `Sources`, gets the exit code policy of the command, and builds `Config` and `Services`.
3. The command runs and returns `Result<ExitCode, Error>`.
4. `main` prints the error, if any, and applies the exit code policy to the result.

Errors that occur before the command runs use `ExitCodePolicy::default()`. Errors are printed and exit codes are decided in `main` only.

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

`Services` holds the HTTP agent and the credential store. `main` creates them once from `Config`, and commands receive them.

`Services::api_client(config, scopes)` returns a client of the GitGuardian API for the instance of the config. It reads the token from the credential store, or uses `GITGUARDIAN_API_KEY`, checks the token and its scopes, and sets the retry policy and the user agent. It also returns the secrets engine version that the API reports. Commands that call the API use it instead of building a client themselves.

`tls.rs` builds the HTTP agent. It uses the platform verifier, plus the CA bundle of the config or, without one, the Mozilla roots. Connecting, and each read and write, fail after the API timeout.

### `error.rs` and `exit_code.rs`

`Error` holds a `Cause` and context lines. A cause describes what failed and does not name a command. Commands add context lines instead.

`exit_code.rs` contains the exit codes and how errors map to them. Its public items are `ExitCode` and `ExitCodePolicy`. `ExitCodePolicy::apply_to` returns the exit code of a command's result. The mapping from causes to exit codes is private to this module.

### `subcommands/`

`ai_hook` has its own config loading, error messages and mapping from errors to exit codes. It will be moved to the structure above last. Until then, do not change it. When a new `Cause` is added, add the match arms that its matches require, and nothing else.

## Tests

Tests cover logic that can be wrong. They do not reimplement the logic under test, repeat other tests, or test third-party crates. Parameterized cases use `yare`. Each test has a short GIVEN, WHEN, THEN docstring.

Tests that change environment variables or the current directory hold `test_support::exclusive()` and restore what they changed.
