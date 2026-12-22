# Contract tests

Black-box tests that run ggshield as a user would, against the Python or the
Rust implementation, and compare what comes out with recorded expectations.

## Layout

One folder per test:

```
tests/contract/api_status/json_output/
  test.yaml          # how to run the command (command, env, stdin)
  work/              # input files, copied to {{work}} before the command runs
  home/              # optional starting state, copied to {{home}} (.gitguardian.yaml...)
  config/            # optional, copied to {{config}} (auth_config.yaml: logged-in instances)
  data/              # optional, copied to {{data}} (installed plugins...)
  cache/             # optional, copied to {{cache}} (docker/: layers already scanned)
  api_calls.yaml     # API calls replayed by the local mock (absent = none expected)
  expected/
    expected.yaml    # exit code, and how each output is compared
    stdout.json      # recorded stdout (stdout.txt when it is not JSON)
    stderr.txt       # recorded stderr (absent = must be empty)
    files/           # files the command created or changed, per sandbox folder:
      home/.gitguardian.yaml        #   files/<work|home|config|data>/<path>
      config/auth_config.yaml
```

Tests are grouped by command. `configuration/` adds cases of the configuration
that every command shares (the `.env` file, config files, environment variables,
global options). Like the source tests in `api_status/`, they run `api-status`,
which shows where the instance and the API key come from.

Files the command writes are found by comparing the sandbox before and after
the run (the cache folder is left out, except `cache/docker/`: the layers
`secret scan docker` already scanned, which a port must keep the same way). In a `.git` folder, only `config` and
`hooks/` are compared: the index, logs and refs change whenever git runs. A `.git` folder is stored as `_git` under
`expected/files/`, since git refuses to track a path containing `.git`. Files it deletes are listed in
`expected.yaml` under `deleted_files`.
Symbolic links are left out of the comparison: a file written through a link is
reported at its target. Only text files are supported: a command
that writes a binary file fails the test (no ported command does), unless the
file is set to `bytes` (see below).
For text files, `expected.yaml` lists a compare mode per file under `files:`,
set by `--record`: `data` for `.yaml`, `.yml`, `.json` and `.toml` (parsed and compared
as data, so formatting, key order and comments don't matter), `full` for the
others (exact text, after placeholders). Change a mode by hand when needed (e.g.
`full` to check a rewritten config keeps its comments); re-recording keeps it.
`bytes`, set by hand before recording, compares the exact bytes written: line
endings and encoding included (CRLF, cp1252), with no placeholders, so the file
must not hold a sandbox path. The permissions of each written
file are recorded under `file_modes` (`auth_config.yaml` must stay `'0600'`,
it holds tokens); input files are copied as 0644 (0755 if executable),
`config/auth_config.yaml` as 0600 and with the line endings of the platform
(CRLF on Windows), like ggshield writes it (so a command that writes it back
unchanged is not reported), and the
command runs with umask 022, so modes are the same on every machine. Modes are not checked on Windows.

`test.yaml`:

```yaml
command: [api-status, --json]
setup: # optional; commands run in {{work}} before it: git, ln, chmod, mkfifo
  - [git, init]
cwd: src # optional; folder of {{work}} the command runs in (relative, no placeholder); setup runs in {{work}}
env: # optional; for the command only, not for setup; a null value unsets the variable
  GITGUARDIAN_INSTANCE: null
stdin: '...' # optional
record_api: false # optional: api_calls.yaml is hand-written, see below
browser: # optional: the harness answers a web login, see "OAuth logins"
  code: contract-test-code
skip_on_windows: hidden prompts read the console on Windows # optional
only_on_windows: click expands wildcards on Windows only # optional
program: git # optional: runs `git <command>` instead of ggshield, see "Git hooks"
```

Input folders hold regular files only. Setup steps make the rest: `ln -s`
for a symbolic link, `mkfifo` for a FIFO, `chmod` for a read-only file or an
unreadable folder. These exist on POSIX only, so a test that runs one needs
`skip_on_windows`. A test with any `chmod` step is skipped as root, which
permissions don't restrict. Files must stay readable, since the harness
compares them: make a file read-only, or a folder unreadable, but not a file.
Whatever happens in the run, the harness then gives folders their owner
permissions back, so the sandbox can be inspected and removed.

Placeholders, replaced as plain text in the command, env, stdin and text files
of `work/`, and turned back into placeholders in the outputs: `{{work}}`,
`{{home}}`, `{{config}}`, `{{cache}}`, `{{data}}` (ggshield's folders),
`{{tmp}}` (the test's temporary root, also `TMPDIR`), `{{mock_url}}` and
`{{ggshield_version}}` (`__version__`, which reports such as SARIF name), and,
in outputs only, `{{temporary_folder}}` for a folder with a random name the
command made in `{{tmp}}` (`tmpzu_pym74ggshield`, `.tmpAb12Cd`). The
most specific placeholder wins: a file in the cache shows as `{{cache}}/...`,
not `{{tmp}}/cache/...`. A value URL-encoded (a URL inside a query) is turned
back into its own placeholder, `{{mock_url:urlencoded}}` for example, so the
encoding is still compared. OAuth logins add three placeholders, for values
that change on every run: see "OAuth logins".

The identity of the machine, which `honeytoken plant` sends in `machine_info`,
shows as `{{machine_id}}` (the hardware id ggshield derives) and `{{hostname}}`.
The sandbox's `~/.ggshield/machine_id` is created beforehand with a fixed id,
so the command does not write it on a machine without a hardware id. When the
command fails to read the hardware id (on Windows, WMIC and PowerShell may
time out under load), it sends the fixed one: both show as `{{machine_id}}`. The user
is the same everywhere: `LOGNAME`, `USER`, `LNAME` and `USERNAME` are set to
`contract-user`, which Python's `getpass.getuser()` reads before asking the OS
(a Rust port must read them too).

`{{command_id}}` only appears in outputs. ggshield sends a random id in the
`GGShield-Command-Id` header on every run, and JSON output repeats it. When the
command sent exactly one id to the mock, that id shows as `{{command_id}}` in
outputs and written files.

## Docker images

`secret scan docker` runs the real `docker`, so its tests need a daemon that
runs Linux containers: with `requires_docker: true`, a test is skipped without
one (the macOS and Windows CI runners). The sandboxed `HOME` hides the docker
context, so the harness passes the daemon's address in `DOCKER_HOST`. A daemon
that needs more (TLS certificates) counts as missing.

Images are described as text, in `images/<name>/image.yaml` (see
`harness/docker.py`), with one folder of files per layer, and packed into
`{{tmp}}/images/<name>.tar` before setup, with fixed dates and modes: layer IDs
are the same on every run. Setup loads them:

```yaml
requires_docker: true
setup:
  - [docker, load, -q, -i, '{{tmp}}/images/app.tar']
command: [secret, scan, docker, 'ggshield-contract/no-secret:v1']
```

Pulling an image would need a registry: a test of the pull puts a `docker`
stub first on `PATH` (`'{{work}}/bin:{{path}}'`), which fakes `pull` by loading
the archive and hands everything else to the real docker, `{{docker}}`. Its
tag holds `{{run_id}}`, unique to the run, so no parallel run has loaded it;
the harness removes such tags after the run.

`secret scan docker-archive` reads the archive itself, without docker: its tests
pass it directly, have no `requires_docker`, and run on all three systems.

```yaml
command: [secret, scan, docker-archive, '{{tmp}}/images/app.tar']
```

For these tests, `image.yaml` can also describe other archives: `gzip: true` on
a history step (a gzipped layer) or at the top (the whole archive gzipped), and
`manifest: false` (no `manifest.json`).

## Git hooks

A hook command (`secret scan pre-push`) can also be run as git runs it. With
`program: git`, the command runs `git` instead of ggshield, `git push` for
example. The hook script, in `work/`, calls `{{ggshield_command}}`: the
ggshield under test, as a shell command line (`<python> -m ggshield` or the
Rust binary, with forward slashes, since git runs hooks with `sh` on Windows
too). `{{ggshield}}` is another value: the path ggshield writes into the hooks
it installs, which Python cannot run on its own. Setup points `core.hooksPath` to the script's folder, and the script
must be executable. A remote is a bare repository in `{{tmp}}`, which is not
compared.

## Running

```
uv run pytest tests/contract --impl=python                          # validate against Python
uv run pytest tests/contract --impl=rust                            # validate against the Rust binary
uv run pytest tests/contract/api_status/json_output --impl=rust     # one test
uv run pytest tests/contract/api_status --impl=python --record      # record expected output
uv run pytest tests/contract --impl=rust --lf --record              # re-record what just failed
uv run pytest tests/contract/quota/json_output --impl=python --record-api   # record the API calls too
```

Without `--impl`, contract tests are skipped.

Record on Linux or macOS only: `--record` and `--record-api` refuse to run on
Windows, which prints other paths and has no POSIX file modes. Validation runs
on all three.

- `--record` saves the output as the expected output. It replays `api_calls.yaml` and
  never calls the real API.
- `--record-api` runs the command twice. First against the real API
  (`GITGUARDIAN_API_URL`, default `https://api.gitguardian.com`) with your key
  from `GITGUARDIAN_API_KEY`, with real values, so chained calls work. Each
  call is recorded with placeholders, in the request and in the answer, which
  can send back a sandbox path (replay expands them again); the
  recorded calls are then scrubbed with `scrub.yaml` (a replaced value is also replaced
  in later requests that sent it back) and saved. Then a replay against the
  scrubbed calls, whose output is saved as the expected output: it matches
  `api_calls.yaml`, and never contains a real value. If a request to the real
  API fails, or a path has no entry under `response_json` in `scrub.yaml`
  (`{}` when its answer holds nothing to replace), the test fails and
  nothing is saved.
- A `response_json` rule in `scrub.yaml` names a field by its path in the
  answer: `version` for a top-level field, `[].policy_breaks[].incident_url`
  for a field inside lists, where `[]` stands for every item. A missing field
  is skipped. An empty value (`null`, `""`) is kept, as it can carry meaning,
  such as an unknown secret that has no incident.
- A `request_json` rule, with the same field paths, sets a request field
  whose value changes on every run to a fixed value, such as the duration
  `ai discover` sends. The mock applies it to every request body it receives:
  on replay before matching, and with `--record-api` before saving. A missing
  field is not added, so the request still fails to match.
- Tests with `record_api: false` keep their hand-written `api_calls.yaml`
  (error answers the real API never gives a valid key: 401, 403, an HTML
  page): `--record-api` records their expected output like `--record`.
- A `delay: <seconds>` on an answer, written by hand, makes the mock wait that
  long before answering: set the command's timeout below it
  (`GITGUARDIAN_API_TIMEOUT`) to test what happens when the API is too slow.
  A request that comes again (a retry) fails the test, as any extra call does.
  `--record-api` records no delay: keep it in a test with `record_api: false`.

`--impl=rust` runs `rust/target/release/ggshield` (or `--rust-bin`).

Each test runs one real `ggshield` process in its own sandbox, against its own
mock server. Each pytest worker makes the sandboxes in one folder (on Windows,
restricted once with `icacls`, the sandboxes inherit its access). Each mock
listens on `127.0.0.1` and `::1`, so a client that tries IPv6 first for
`localhost` does not wait for a refused connection (about 2 s on Windows),
starts without looking up the host's name (up to 35 s on macOS runners), and
stops as soon as the command is done. `--per-case-setup` instead restricts every
sandbox, and runs every mock as the stdlib's server is (IPv4 only, host name
lookup, 0.5 s shutdown poll): add it to the pytest command to roll back, or to
compare. `scripts/ci/contract_bench.py`
measures both (see `scripts/README.md`).

## Fixtures

Use fabricated secrets only (or GitGuardian's test tokens). `work/`,
`api_calls.yaml` and `expected/` are ignored by the repo's own secret scan
(`.gitguardian.yaml`), so a real secret committed there would not be caught.
They are also kept byte for byte: pre-commit formatters skip them and
`.gitattributes` turns off line-ending conversion.

## OAuth logins

`auth login` gets a token in two steps: the user signs in on the dashboard, which
gives a code, then ggshield exchanges the code for a token
(`POST /v1/oauth/token`). The harness stands in for the user and the dashboard,
so both login methods can be tested end to end.

- `--method oob` prints an authorize URL and reads the code from stdin: give
  it in `stdin`.
- The web method prints the authorize URL, opens it in the browser, and waits
  on a localhost server for the browser to come back with the code. With
  `browser:` in `test.yaml`, the harness reads the URL as the command prints it
  (stdout or stderr), and calls that server with the query parameters given
  (`code: ...`, or `error: access_denied`), plus the `state` of the URL. Give
  `state` to send another one, or `state: null` to send none. A list makes one
  call per entry, in order (a forged call, then the genuine one). What the
  server answers each call (a redirect to the dashboard's success or error page)
  is saved as `browser` in `expected.yaml`.

`BROWSER` is a Python script that writes down the URLs it is given (run as
`<python> <script> %s`, so in a test with `browser:` the paths of Python and of
the sandbox must have no space): the command must
open the URL it printed, once, with `$BROWSER` (Python's `webbrowser` honours
it; a Rust port must too). A command that opens a browser in a test without
`browser:` fails. When the redirect_uri is not `http://localhost:<port>`, the
command is stopped at once. Problems of this kind (no URL, a call that fails,
the wrong URL opened) fail the test and are never recorded.

PKCE values are random: the token request sends a `code_verifier` whose SHA-256
is the `code_challenge` of the authorize URL. The mock replaces the verifier
with `{{code_verifier}}` before matching the request, and the challenge shows as
`{{code_challenge}}` in the outputs. What is checked instead, with the API
calls: the two belong together (S256), have the format of RFC 7636, and the
verifier is random (never sent twice in a pytest session).
`{{callback_port}}` is the port of the web login's localhost server: only the
port is replaced, so the host and the encoding around it are still compared.

Form bodies (`a=1&b=2`, as in the token request) are compared as data, like
JSON: field order and URL encoding don't matter.

The command runs with no controlling terminal, so hidden prompts (the token
of `--method token`, the code of `--method oob`) read stdin instead of waiting
for the developer. On Windows, they read the console instead: tests marked with
`skip_on_windows: <reason>` in `test.yaml` (those that reach a hidden prompt)
are skipped there.

Tests marked with `only_on_windows: <reason>` record behaviour that exists only
on Windows, such as click expanding wildcards in the arguments: they are
skipped elsewhere. Recording refuses to run on Windows, so write their
`api_calls.yaml` and `expected/` by hand (`record_api: false`).

## Comparing

Outputs are compared exactly after cleanup (colours, line endings, placeholders).
JSON output is compared as data. For help, usage and error messages, which
differ between Python and Rust, write `expected/expected.yaml` by hand:

```yaml
exit_code: 0
stdout:
  contains: [--json, --instance]
  absent: [--all]
stderr: full
```

`absent` is optional and lists words that must not appear. It checks that a
value stays hidden, such as a secret that must be masked: `contains` asks for
its first characters, `absent` for the full value.

When the two implementations print the same thing in two formats, and the
difference is intended, `matches` takes regular expressions. Each one must match
a part of the output; `^` and `$` match at each line. Give an example of both
formats in the comment of `test.yaml` (`--record` rewrites `expected.yaml` and
drops its comments):

```yaml
stderr:
  matches: ['(\[D\]| DEBUG ThreadId\()']
```

A stream can have both `contains` and `matches`. Use `matches` only for an
intended difference: it shows that each output is acceptable, not that both are
the same.

When the exit codes differ on purpose, `exit_code` takes the list of accepted
codes, such as `exit_code: [128, 3]`. Give the reason in the comment of
`test.yaml`.

`--record` updates the exit code and `full` outputs, and keeps `contains`,
`matches` and `absent` lists, and a list of exit codes that holds the code.

On Windows, `\` and `/` are compared as the same character, in outputs and
written files: Windows prints paths with `\` (`.git\hooks\pre-commit`), and
recordings come from Linux or macOS. An escaped `\\` reads as `/` too: git
writes a path into its config files that way. In JSON output and files compared as
`data`, this applies to the parsed strings, so JSON escapes are left alone. A `\`
printed instead of a `/` is only caught on Linux and macOS.

API requests must start with `/exposed`: ggshield treats the mock, on localhost,
as a self-hosted instance. The mock removes the prefix, and `api_calls.yaml`
stores paths without it. They must match `api_calls.yaml` (method, path, query,
JSON body), in any order; an unexpected or missing call fails the test. Two
forms that the API reads alike are equal: `True` and `true` in a query parameter,
and a null member and a missing member in a JSON body. For a value the command
generates, such as a random name, a JSON body string written
`"{{match:<regex>}}"` in `api_calls.yaml` matches any string the regex fully
matches (`"{{match:ggshield-[A-Za-z0-9]{8}}}"`); `--record-api` saves the value
sent, so the pattern is written by hand. The documents of a scan
(`/v1/multiscan`, `/v1/scan/create-incidents`) match in any order, and the
replayed answer gives their results in the order of the request: ggshield can
send files in any order. On Windows, `\` reads as `/` in the strings of a JSON
body, as in outputs: ggshield sends paths with `\` there. The headers a call
lists are checked too: a value is compared exactly (`Token {{api_key}}`
for the fake key), `'*'` only requires the header to be present, `null` requires it to be absent
(`--record-api` writes `null` for the `absence_recorded` headers of
`scrub.yaml` that were not sent), and headers
not listed are ignored. `--record-api` decides which headers to save from the
`request_headers` lists in `scrub.yaml`, and saves calls in a stable order.
