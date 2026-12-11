# ggshield in Rust

This crate builds the `ggshield` executable of the standalone bundle. It runs the commands implemented in Rust and passes the other commands to the Python implementation, `ggshield-py`, which is next to it in the bundle.

## Code structure

### `main.rs`

`main` runs a command in these steps:

1. `dispatch` decides whether the command runs in Rust or in Python.
2. `main` builds `GGShield` from the command line and passes the parsed arguments to the command.
3. The command loads its `Sources`. `subcommands::build_config_and_services` builds the `Config`, the `Ui` and `Services` from them, shows the config warnings and, between the `Ui` and `Services`, starts the log output if the config asks for one. Then the command runs.
4. Right before it returns, the command applies its exit code policy to its result and returns `Result<ExitCode, Failure>`.
5. `main` prints the error of a failure and exits with the code.

Exit code policies are applied in the command only, because only the command has its sources. An error while the sources are loaded gets `ExitCodePolicy::default()`. Nothing before the command can fail: arguments that clap or `GGShield` cannot take go to `ggshield-py`. An error that ends a command is printed, with `ui::print_error`, in `main` only. A scan that goes on after an error, such as a document that GitGuardian rejected, prints it with `Ui::error` in the progress handler.

### `dispatch.rs`

A command runs in Rust if clap parses its arguments. Other arguments, including options that the Rust command does not support, go to `ggshield-py`. The AI hook is recognized by its exact arguments before clap runs.

clap prints the help of a native command while it parses the command line, before the config is loaded. Only the arguments of a native command without subcommands declare a help flag, `-h` and `--help`. `ggshield` and the groups of commands, such as `ggshield secret scan`, have none: clap would show their help with the native commands only. A help request for them fails to parse, so `main` hands it to `ggshield-py`, because only Python knows every command. A new native command declares the help flag in its arguments.

A group such as `auth` requires a subcommand. `ggshield auth` alone, and any Python-only subcommand of a group, then fail the parse and go to `ggshield-py`. `cli::is_native_help` treats only a leaf command, such as `ggshield auth login`, as native, so `ggshield auth --help` goes to `ggshield-py` too.

### `cli.rs`

`GGShield` and `Subcommand` define the command line. The command line of a command mirrors the Python one: nested subcommands, and options accepted where Python accepts them. Options that Python accepts on every level are `global = true`.

`Subcommand::run` passes the parsed arguments to the group of the command. The group loads the sources, gets the config and the services from `subcommands::build_config_and_services`, and applies the exit code policy. For the secret scan commands this is `subcommands::secret::scan::run`, and for the machine commands `subcommands::machine::run`. `api-status` and `quota` have no group, so `subcommands::api_status::run` and `subcommands::quota::run` do it. The machine commands drop the values of `.env`, and the instance and the `insecure` setting of the local config file, so that the directory they run in does not choose the server or how ggshield connects to it. A command is a function in a module under `subcommands/` whose path follows the command path, for example `subcommands::secret::scan::docset::run` for `ggshield secret scan docset`. It receives the sources, the config and the services.

`Subcommand::run` creates the `CommandInfo` of a run: its ID, a UUID, and its path, such as `ggshield secret scan docset`, read from the parsed arguments. The API requests and the JSON report of the command use the ID.

### `config/`

`Sources` reads the command line, `.env`, the process environment, the local config file and the global config file, in this order of precedence. As in Python, a variable in `.env` hides the same variable in the process environment, which is then not read. A `Setting` lists where a value can come from. `Sources` returns a `ConfigParameter` with each value and its source, in order of precedence. An invalid value is an error that names its source. `Boolish` reads a boolean from words such as `yes`, `off` or `1`, as Click does in the Python ggshield. `GITGUARDIAN_EXIT_ZERO` and `GITGUARDIAN_FAIL_ON_SERVER_ERROR` use it. `Setting::ignore_empty_variable` reads an empty variable as unset, as Click does for an option with a variable. An empty variable in `.env` still hides the process one.

Native commands read version 1 and version 2 config files. A file without `version` is a version 1 file, converted to version 2 with deprecation warnings. `ConfigFile::read` checks the version of a file and converts a version 1 file, so every reader of `Sources` gets version 2 content and its warnings.

`Config` holds the settings that all commands use, such as the instance, the API key, the API timeout and the user agent. The instance that the machine is enrolled with replaces the built-in default instance: `build_config_and_services` reads it from the credential store and passes it to `Config::load`, which records it as an `Enrollment` value, below every source. The AI hook does the same in its own config loading. A command reads its own settings from `Sources`. A command has its own config type only when some of its settings come from more than the command line. Config types hold data only.

`Config::load` returns the config together with what the person should know about the settings: a deprecated option, a key of a config file that is deprecated, written with dashes or unknown, a `/v1` path in the API URL, and a `GITGUARDIAN_DOTENV_PATH` that names no file. A warning is produced where its setting is resolved. The config is built before the `Ui`, so config code does not print the warnings, and `Config` does not hold them. The command prints them once the `Ui` exists. `config/file.rs` lists the keys that a version 2 config file can hold. A new key is added to that list.

### `services.rs` and `tls.rs`

`Services` holds what all commands that call the API share: the HTTP agent, the credential store, the cache of the token checks and the `Ui`. Logic that only some commands need, such as the scan limits or the scan cache, belongs to those commands or to the scan pipeline. The group of a command creates them once from `Config`, and the command receives them. The `Ui` is created before the other services, because the log output needs it. `Services::new` prints a warning if the config disables the TLS verification.

`Services::api_client(config, telemetry)` returns an `ApiClientBuilder`, the only way to build a client of the GitGuardian API. The client talks to the instance of the config and sends the headers of the telemetry with every request. By default it reads the token from the credential store, or uses `GITGUARDIAN_API_KEY`, and retries a failed request up to five times. `token` gives a token that the command already has instead, such as the enrollment token of `machine enroll`. `instance` gives an instance that the command resolved itself, such as the instance of an SSO URL in `auth login`. `scopes` sets the scopes that the token must grant. `without_retries` makes the client send each request once, for a call that must not reach the API twice, such as the enrollment of a machine, the renewal of its token or the requests of `auth login`. `check` checks the token and its scopes, and returns an `ApiClient`: the client and what the check found, as an `AuthCheck`. It holds the scopes of the token, the secrets engine version and the metadata of the instance, such as its scan limits and remediation messages. A command reads from it what it needs. `build` returns the client without a check, for a command that reports on a token the API may reject, such as `api-status`, that sends a token the API has just issued, such as `machine enroll`, or that renews its own token, such as `machine renew`, or whose first request is the one the API checks the token with, such as `honeytoken plant`. `RemediationMessages::pre_commit`, in `cache/auth_check.rs`, falls back to the message of the Python ggshield when the instance sets none. A failed request for the metadata of the instance fails `api_client`, as in the Python ggshield.

An answer that `gitguardian-api` cannot read is an `ApiError::Deserialize`. For a scan, an answer that is not JSON means that GitGuardian did not scan the content, and JSON that is not a scan result fails the scan. For the metadata request, it means that the instance URL is wrong.

A machine access token is sent with the ID of its machine, because the API requires it with each request of such a token. `Telemetry::with_machine_id` sets that ID.

`cache/` holds the token check cache and `CacheKey`, the key that identifies an entry of a cache: the SHA-256 of its parts, separated by NUL, as in Python. The scan cache, the token check cache and the caches of the AI hook all use it.

`cache/auth_check.rs` keeps the last successful check of a token in `auth_check.yaml`, in the cache directory of ggshield. The file, its format and its lifetime of five minutes are those of the Python ggshield, so both share their checks. It holds the scopes of the token, the secrets engine version, the scan limits and the remediation messages of the instance, for one instance and one token. Only `Services::api_client` reads and writes it, and `Services::invalidate_auth_check` removes it. While a check with the required scopes is valid, `api_client` sends no request. Otherwise it checks the token and stores the check. A token given with `token` is checked on every call, and its check is not stored. The cache holds checks of the user's token only. Unless the cache holds the metadata of the instance, it fetches it at the same time as it checks the token. If the metadata cannot be fetched, the command fails, as in Python. `subcommands::secret::scan::run` removes the check when the API rejected the token, whether the command failed or a secret was found before the rejection. `ggshield auth logout` removes the check before it revokes the token, and after it removes a token that it does not revoke.

`Services::read_token(instance, request)` reads a token from the credential store. Without a token, its error tells how to get one. `Services::read_user_token(config)` returns `GITGUARDIAN_API_KEY`, or else the token of the user, never the machine token. `api-status` and `quota` use it, then pass the token to the builder. `Services::require_token(config)` fails as `api_client` does when no token is available, without a request, for commands that need the token before they read their input.

`telemetry.rs` holds what ggshield reports about itself with each API request. `Telemetry` has one field for each header: the user agent, the ggshield version, the command ID and path, the operating system, the machine identifier, the user name and, for a scan command, the scan options. The operating system, the machine identifier and the user name come from the `gg_machine_info` crate. A command builds one `Telemetry` and passes it to `Services::api_client`, so every API request carries it. `to_headers` turns the fields of a value into headers, named with `serde(rename)`. `machine_hostname(sources)` returns the host name that hook commands send with their scan requests only, so a command adds it to the metadata of its scan input and not to `Telemetry`. It is `None` if endpoint registration is off or on a CI runner. It comes from `gg_machine_info::Hostname`, which reads `COMPUTERNAME` first on Windows, as the Python ggshield does.

`tls.rs` builds the HTTP agent. It uses the platform verifier, plus the CA bundle of the config or, without one, the Mozilla roots. Connecting, and each read and write, fail after the API timeout.

### `output.rs` and `ui.rs`

A command writes three kinds of text. `output.rs` and `ui.rs` each handle one kind and do not use each other. Log lines need no module.

| Kind                  | Module                        | Destination                    | Shown                          |
| --------------------- | ----------------------------- | ------------------------------ | ------------------------------ |
| Result                | `output.rs`                   | stdout, or the `--output` file | always                         |
| Messages and progress | `ui.rs`                       | stderr                         | by verbosity                   |
| Log lines             | none, the macros of `tracing` | stderr or the log file         | with `--debug` or `--log-file` |

`Output` is where a command writes its result, as text or as JSON. `FormatArgs` and `Format` are the `--format` and `--json` options of a command whose result is text or JSON. The command matches on the format and calls `Output::text` or `Output::json`. `output.rs` also holds the text helpers that results share.

`Ui` prints errors, warnings, messages and verbose messages, and creates a `Progress`. Code that tells the person something receives a `&Ui`. Code that receives none prints nothing, and returns what it has to say as data or writes a log line.

The values of these modules live as long as what they describe:

| Lifetime | Values                                          |
| -------- | ----------------------------------------------- |
| Process  | `Ui` in `Services`                              |
| Command  | `Output`, built from the options of the command |
| Scan     | `Progress`, in `ProgressOutputHandler`          |

A `Progress` is removed from the terminal when it is dropped. The scan drops it before the report is written, and `main` prints an error after the command returned. So neither the result nor an error is printed while a bar is shown. A message or a log line can be, so they are printed through the `Ui`.

`ui/progress.rs` holds everything about progress bars, and is the only user of the `indicatif` crate. The `Ui` holds the set of bars and prints each message through it, so a message appears above a bar.

Prompts go through `Ui::prompt_hidden`. As Python's getpass, it prompts on the terminal of the process (`/dev/tty`, or `CONIN$` and `CONOUT$` on Windows) and hides what is typed, even if stdin or stderr is redirected, through `ui/prompt.rs`, the only user of the `rpassword` crate. Without a terminal, it prompts on stderr and reads a line of stdin, so prompts work in pipes and tests. Apart from prompts, a command may read data piped on stdin, such as the token of `ggshield auth login`. The end of the input is `None`: the command then returns `Cause::Aborted`, which `print_error` prints as `Aborted!` and which exits with 1.

Log lines are written with the macros of `tracing`. Without a log output they are dropped. `Config::log_output` is the log output: the file of `--log-file` or `GITGUARDIAN_LOG_FILE`, or else stderr with `--debug`, `--log-file -` or `debug: true` in a config file. A log output also sets the verbosity to its highest level. `log_output::write_log_lines` installs the `tracing` subscriber for it before `Services` are built, so lines written while the config is loaded are dropped. Lines for stderr are written through `Ui::log_writer`. Lines for a file are added at its end.

The subscriber also receives the lines that dependencies write with the `log` crate, such as the HTTP client. It writes the lines of this crate at all levels, and the lines of dependencies up to the debug level. Dependencies must stay at debug: at the trace level the HTTP client writes whole requests, with the token and the scanned content.

A failure that a command continues after, such as a scan cache that cannot be written, is logged with `warn!`.

### `error.rs` and `exit_code.rs`

`Error` holds a `Cause` and context lines. A cause describes what failed and does not name a command. Commands add context lines instead. Error messages do not have to be those of Python: a command uses the generic causes, and adds what is specific to it as context. Only a command with many failures that no other command has owns one `Cause` variant for them, such as `Cause::Login(LoginError)`.

`Cause::Git` holds the `GitError` of a git command, such as a failed command or a timeout.

`exit_code.rs` contains the exit codes and how errors map to them. Its public items are `ExitCode`, `ExitCodePolicy` and `Failure`. `ExitCodePolicy::apply` returns the exit code of a command's result, and for an error a `Failure` with the error and its code. The mapping from causes to exit codes is private to this module. A token that a scan request rejects leads to the usage failure code, as in the Python ggshield. A token that the check before the scan rejects leads to the authentication failure code.

`ExitCodePolicy::new` reads `exit_zero`, and fails if `GITGUARDIAN_EXIT_ZERO` is not a boolean as Click reads it, which `config::Boolish` parses. A command whose `fail_on_server_error` can be off sets it in the policy, as `pre-commit` does. With it off, an unavailable server leads to the success code, and the error says that the checks are skipped.

### `git.rs`

`git.rs` runs the git command line for the commands that read a repository. It uses nothing else of the crate, so that it can become a crate of its own. Code added to it reads no settings and names no ggshield concept. `git.rs` holds the module declarations and re-exports, `git/repository.rs` the implementation. `Git::new(GitOptions)` takes the timeout and the global config of the git commands. `subcommands::git(sources)` reads them from `GG_GIT_TIMEOUT` and `GG_GIT_CONFIG`. As in the Python ggshield, a command reads them when it starts, and a timeout that Python cannot use fails the command with a config error, `ConfigError::InvalidValue`. `Git::repository(dir)`, or `Git::current_repository()` for the current directory, looks git up on `PATH` with `gg_fs::find_executable`, at the first git command, as Python does. The current directory is searched only when an entry of `PATH` names it. Every call runs as in the Python ggshield: with `LANG=C`, without the system config, with the global config of `GitOptions` only, and with `core.quotePath=false` and `safe.directory=*`. Its output is read as UTF-8, and invalid bytes are dropped. It fails outside a repository and returns a `Repository`, whose methods are the queries that the commands need. A git command line gets at most `MAX_FILES_PER_GIT_COMMAND` paths. `Repository::file_shas` splits longer lists itself, and the callers of `Repository::staged_patch` split them. `Repository::remote_url` returns the URL as git gives it, and `subcommands/secret/scan/repository_url.rs` turns it into the repository URL of the request headers, with `GITGUARDIAN_GIT_REMOTE_FALLBACK_URL` as fallback. `git/patch.rs` parses the output of `git diff --raw -z --patch` into one `PatchEntry` per file: a `FilePatch` with its path and hunks, or a binary file.

### `scan_pipeline/`

The scan commands share the pipeline. The pipeline does not deal with exit codes.

- `SecretScanConfig` holds the settings of a secret scan. `SecretScanArgs::into_config` builds it from the command line and `Sources`. Its ignored paths always include `DEFAULT_IGNORED_PATHS`.
- `ScanInput` is the content a command scans. It returns scannables, each of which can be an error, their number if it is known, and metadata that the API scanner sends as request headers, with `to_headers`. `SCAN_TYPE` is the type of the scan in the reports. The input sets the `ReportScan` in the `Origin` of each scannable: `Command` for the scan of the command, or `SubScan(id)` for a scan within it, such as the scan of one docset file. Before the scannables of a sub-scan, the input returns an `InputItem::SubScan` that announces it. The scanner passes it on as `ScanEvent::SubScan`. Events that need no request, such as a sub-scan or a skipped document, keep the order of the input among the events of the documents of a batch. The JSON report lists the results of each `SubScan` as a scan of its own. The input also sets the `path` of an `Origin` if the JSON report shows a file name other than the name of the scannable, as for the documents of a docset. The report handlers do not know which command runs.
- `Scanner` turns scannables into `ScanEvent`s. The first event, `Started`, holds what the reports show about the scanner, such as the version of the secrets engine. The API scanner is the only scanner. It sends its requests with the client of `Services::api_client`. It reads the scan limits from the check of that client with `ScanLimits::from`, and the config can override them. An error of the input ends the scan, and no request is sent after it. It sets the ignore reason of each secret and leaves ignored secrets out of the secrets of a result, in `Scanned::ignored_secrets`, unless the config keeps all secrets. No other part of the pipeline decides whether a secret is ignored. With `with_incident_details`, the API scanner also fetches the details of the dashboard incident of each reported secret, once per incident, and stores them in the secret. The JSON and SARIF reports show them. A secret has no details if the API refuses the request for a reason other than the token. Any other failed fetch ends the scan. A request that GitGuardian rejects with status 400 skips its documents, each with the whole message of the API, which is not parsed.
- A scannable is a file or a patch, its `ContentKind`. The matches of a secret in a patch hold the numbers of their lines in the file before and after the change, and the text report shows these in place of the line index. The JSON report shows them as the `pre_line_*` and `post_line_*` fields of a match.
- `Exclusions` matches paths against the ignored paths of the config. These are the glob-like patterns of `gg_fs::glob`, as in the other GitGuardian clients: a pattern without a leading `/` matches at any depth, `*` matches within one path component, `**` across components, and a trailing `/**` a directory and everything under it. A command that lists paths before it reads them builds it, as `pre-commit` does.
- `ScanCache` keeps results without secrets on disk for 15 minutes. A command that caches results creates it in the cache directory of ggshield and passes it to `Pipeline::new`. `docset` does not cache results.
- `Pipeline::new(result_cache)` returns the pipeline of a command. `Pipeline::run(scanner, input, output_handler)` passes the result cache to the scanner and stores each result without secrets and without ignored secrets in it, if the command gave one. It counts the secrets and the ignored secrets in the summary, passes each event to the output handler, and lets the handler finish. It does not know the output formats, the `Ui` or `.cache_ggshield`. If no secret was found and some content could not be scanned, it returns all scan failures as an error and the handler does not finish, so no report is written.
- `Summary` is the outcome of a scan. It contains all errors, each with the report scans of the content it concerns. `Summary::reported_failures` chooses one failure per report scan: the first that is not a server outage, else the last. A scan command returns the summary to `subcommands::secret::scan::run`, which prints each reported failure as an error, as Python does in every format, and derives the exit code. The JSON report puts each reported failure in the errors of its scan.
- `OutputHandler` is the trait for reporting the events of a scan. It is specific to scans. Other commands write their result to an `Output` directly. A pair of handlers is a handler: each event goes to the first and then to the second, and they finish in that order. Pairs nest, so a scan can have any number of handlers without boxing. `ReportOutputHandler` is the text, JSON or SARIF handler, which builds the report and writes it to an `Output`. `ProgressOutputHandler` shows a message for skipped content, an error for a document that GitGuardian rejected, a verbose message for each sub-scan and for scanned content, and the progress bar, on the `Ui`. A step of the bar is a sub-scan for scannables that belong to one, and a scannable otherwise, and `ScanInput::total` counts the same steps. `LastFoundSecretsOutputHandler` lists the secrets found in `.cache_ggshield`. As in the Python ggshield, it adds that file to `.gitignore` only if an earlier scan wrote it. A command gets all three from `output_handlers(secret_config, command_id, input, ui)`. The progress handler is first, so that the bar is removed before the report is written. The report handler is last, so that `.cache_ggshield` is updated even if the report cannot be written.

### `honeytoken/`

`honeytoken/` plants honeytokens on the machine for `honeytoken plant`.

- `resolve_targets` returns the users to plant for: the current user, the user of `--user`, the home of `--user-dir`, or, as root on Unix, every user whose home looks like the home of a person. `Target::machine_info` is the machine and the user that the API keys deployments on. The user name, the accounts, the host name and the machine ID come from `gg_machine_info`.
- `reconcile` gets the deployments of one user from the API, applies them to the files of the user, and confirms each. Removals come before writes, so that a rotation frees the name of the entry. A failed deployment is shown on the `Ui`, prefixed with the user, and the reconciliation goes on; the command returns all failures at the end as `Cause::DeploymentFailures`, whose exit code `exit_code.rs` derives. `EndpointDeploymentsError` and `PlacementError` stay in the module. Each failure becomes a generic cause with context: `Unauthorized` for a 401 or a 403, `ServerUnavailable` for an outage, and `Failed` for a placement error.
- `placement` maps a deployment to its file, under `~/.aws` or `~/.kube`, and writes or removes it. `aws_profile` edits an INI file line by line, and `kubeconfig` edits a kubeconfig with `yaml_edit`. Both keep the other entries and the comments, and decide on text only.
- `secure_file` reads and writes the files of a placement directory. On Unix, it goes through a locked handle on the directory that does not follow symbolic links, refuses files that are not regular or have several hard links, and hands the files to the user before they replace the old ones, for a run as root. It creates a missing directory with `gg_fs::create_dir_all`. On Windows, it uses `gg_fs` for every operation.

### `subcommands/`

`subcommands/secret/scan/` contains the scan commands and `SecretScanArgs`. The options of `SecretScanArgs` are defined on `secret scan` and are `global = true`, so they are also accepted after the scan command, as in Python. The group prints the error of the Python ggshield when `GITGUARDIAN_MAX_COMMITS_FOR_HOOK` is not an integer, and the command goes on. `hook_skip_requested` tells whether the `SKIP` variable of the pre-commit framework names a ggshield hook.

`subcommands/quota.rs` holds `ggshield quota`. Like `api-status`, it reads its token with `Services::read_user_token` and does not check the token. Any answer of the API other than a quota exits with the generic failure code (128), and with `--json` its detail and its status are written as JSON. A request that gets no answer exits with the code for an unavailable server.

`subcommands/auth.rs` holds the `ggshield auth` group and what `login` and `logout` both use: the personal access tokens stored on the device, the name of the credential store of the OS and the error of a failed request. The help of the group fails the parse and goes to Python. `subcommands/auth/login.rs` holds `ggshield auth login`: the token method and the helpers that the methods share. `subcommands/auth/login/` holds the OAuth methods in `oauth.rs`, the local server of the web method in `callback.rs` and the errors that only a login has in `error.rs`. `subcommands/auth/logout.rs` holds `ggshield auth logout`. It revokes the stored token with `POST /v1/token/revoke`, unless `--no-revoke` is given or the token has expired, and removes it from the device. It removes the cached auth check, and it removes the HasMySecretLeaked token from the cache directory when the token was revoked or has expired.

`pre_commit` scans the changes staged in the repository of the current directory, one patch per file, from `git diff --staged`. Before the API checks the token, it reads the remote URL and, during a merge, the paths to scan. It runs `git diff --staged` only when the pipeline asks for scannables, after the token check, as in the Python ggshield. During a merge it scans only the files that differ from both merged commits, unless `--scan-all-merge-files` is set.

`commit_range` holds what the scans of git content share. `patch_items` turns the output of git into input items, named `commit://<revision>/<path>`, and `RepositoryMetadata` holds the request headers of a scan of a repository. `pre_commit` uses both.

`ai_hook` has its own config loading, error messages and mapping from errors to exit codes. It reads its token from the credential store directly, not through `Services`, and sends the machine ID of a machine token itself. It will be moved to the structure above last. Until then, do not change it. It already takes `AiHookFailurePolicy` and `DEFAULT_IGNORED_PATHS` from `scan_pipeline`, `CI_VARIABLES` from `telemetry` and `latin1_header_value` from `utils`, so that each exists once. When a new `Cause` is added, add the match arms that its matches require, and nothing else.

### `utils/`

`utils::browser::open` opens a URL with `$BROWSER` or the opener of the platform.

## Tests

Tests cover logic that can be wrong. They do not reimplement the logic under test, repeat other tests, or test third-party crates. Parameterized cases use `yare`. Each test has a short GIVEN, WHEN, THEN docstring.

Tests that change environment variables or the current directory hold `utils::test_utils::exclusive()` and restore what they changed. `utils::test_utils` holds the helpers that several test modules use. `secret_config` builds a `SecretScanConfig` from a config file and command-line arguments. `secret`, `ignored_secret` and `scanned` build a secret and the scan result of a document. `status_error` builds the error of an API request that failed with a status. A helper that only one test module needs stays in that module.
