# Scripts

This directory contains scripts to help with GGShield development and special usage.

## build-packages/build-packages

Build .pyz, .deb and .rpm packages.

## push-to-cloudsmith

Publish the .deb and .rpm built by build-packages to Cloudsmith.

## release

Provide commands to run the steps required for a release.

To list the commands use `scripts/release --help`.

The script aborts if the `VERSION` environment variable is not set. It must be set to the version we want to release.

The script aborts if the working-tree is not clean (can be bypassed with `--allow-dirty`) or is not on the `main` branch (can be bypassed by defining the `RELEASE_BRANCH` environment variable).

## vulnscan/scan_packages.py

Used by `scan_packages.yml`, which `build_release_assets.yml` and `tag.yml`
call once every OS package is built. Scans those packages with Grype and prints a Markdown
report. See `doc/dev/vulnerability-scanning.md`.

## ci/ci_baseline.py

Measures how long ggshield pull requests wait for CI feedback, and how much runner time they use. It
reads GitHub Actions runs, jobs and steps of the CI, Packages, wheels, Rust, Performance benchmark and
Changelog check workflows. It only reads: it never fetches logs, and authenticates with `GH_TOKEN`,
`GITHUB_TOKEN` or `gh auth token`. Collecting costs about one API call per workflow run, and waits for
the rate limit to reset when it runs out. It also reads one commit status per pull request head. `--keep-remaining N` waits for the next window
before going below N calls, to leave quota for other clients of the same token.

```
scripts/ci/ci_baseline.py collect --since 2026-11-18 --until 2026-12-18 --output runs.json
scripts/ci/ci_baseline.py report runs.json --period 2026-11-18..2026-12-01 --period 2026-12-16..2026-12-18
```

`report` groups pull request runs by revision (PR and head SHA). For ready revisions it prints p50/p90
time from the first job created to the last applicable job, the required checks and the first
failure, by change type, origin and platform. It splits runner time into queue, dependency delay and
execution, and sums runner-minutes per revision across workflows, attempts and the push runs of the
same SHA. Cancelled, still running and draft revisions are counted, never timed. A revision missing a
required check gets no required time.

It then prints, per `--period`, the medians for pull request CI runs whose first attempt ended in
success or failure. A CI run is matched when the other workflows of the same head started within 30
seconds of it and none was rerun, cancelled or unfinished.

The shadow section compares the `CI passed` status (see `ci/ci_gate.py`) with the legacy required
checks on each ready revision. The legacy verdict takes the latest job of each required check, so a
rerun replaces its first attempt; it is green when each passed or was skipped, and has no verdict
while one is missing or running. Superseded and draft heads, which the gate does not judge, are left
out. It counts the pairs, lists every revision where they disagree with the gate's description, and
times both verdicts on revisions where both are green: on a disagreement the gate stops at its first
failure, which would flatter it. `CI passed` is never a legacy check, even once required. The first
line tracks the shadow week: paired revisions against 30, working days against 5, and the change
types covered.

```
scripts/ci/ci_baseline.py collect --since 2026-12-18T08:50:00Z --until 2026-12-25 --output shadow.json
scripts/ci/ci_baseline.py report shadow.json
```

The gate plans with `plan_checks.py` from `main` when it runs. A run whose workflow predates a check
the planner now expects shows that check as failed, as `gate red, legacy green`.

`report` merges several snapshots, a later one replacing the same run. `--min-sample N` prints
`insufficient data` for any group with fewer than N values. `--git-dir` takes a clone with
`origin/main`: a gate red on a revision that started before a planner change landed and was judged
after it counts as `plan changed under the run`. `--fail-on-false-green DATE` exits 1 when the gate
is green on a revision started since DATE that the legacy checks block. `regressions` builds the
revisions of its snapshots, then compares those started between `--since` and `--until` with those
started between `--baseline-since` and `--since`. List older snapshots first: a later one wins for
the same run. It lists each group (all revisions, each change type, each OS) whose p90 time to the
last applicable job or median runner-minutes per revision rose more than 20%, and exits 1 when one
did. It also compares them with one pooled reference, all revisions started between
`--reference-since` and `--since`. A slow drift then alerts once it adds up to about 20% over the
pooled days, and an unfixed regression keeps alerting until its slow days make up most of the pool,
about two weeks with 23 days of reference. A group needs `--min-sample` revisions (default 10) in
the current window and in the window it compares with.

### Monitoring

The `CI monitor` workflow (`ci-monitor.yml`) runs daily at 05:17 UTC and on demand. It collects the
previous two UTC days into a `ci-snapshot-YYYY-MM-DD` artifact kept 35 days, named for the later
day, so runs unfinished at one collection are complete in the next. It then reports the last 7 daily
snapshots in its job summary, with groups under 10 values reported as insufficient data, and in a
separate step compares the 7 days before yesterday, the last day collected only once, with the 7
days before them and with the 23 days before them (`regressions`). It fetches 30 earlier snapshots
for that, the oldest uploaded 30 days ago, within the artifacts' 35-day retention. Until 8 days of
snapshots exist, every group reports insufficient data; until 30 days exist, the reference pools the
days there are. It downloads earlier snapshots only from scheduled or dispatched runs of
`ci-monitor.yml` on `main` (`ci_baseline.py snapshots`), since a fork pull request can run a changed
workflow that uploads an artifact of the same name. A day without a snapshot is named in the summary
and left out. It reads the API only, runs no pull request code and starts no other workflow. The
token allows about 1,000 calls an hour for the repository, shared with the `CI gate`, so the
collector stops at 400 remaining and waits for the next window. A day collected costs about one call
per workflow run, pull request and head; 2026-12-22 had 1,116 runs, 497 of them in the measured
workflows. The runs listing returns at most 1,000 runs per query, so the collector halves a window
until each query is under that cap. Without any snapshot, as when the collection fails, the
comparison step reports insufficient data and the collection step fails the run.

To reproduce a report, download the snapshots from the workflow's runs and run the same command:

```
gh run download <run id> --repo GitGuardian/ggshield --dir snapshots
scripts/ci/ci_baseline.py report snapshots/*/*.json --git-dir . --min-sample 10
```

The report step fails when the gate is green on a revision of the previous day that the legacy
checks block, so each miss fails one run. That miss keeps the legacy checks authoritative: compare
the two on the listed revision, fix the planner or the gate, and add a test for the case before
going on with the rollout. The legacy checks are the nine required checks the gate replaces
(`LEGACY_CHECKS` in `ci_baseline.py`), pinned rather than read from branch protection: protection
requires the gate itself, and a fixed set keeps snapshots of every day comparable, for the false
green check and for the required checks times. The comparison step fails each day while a group
stays more than 20% slower or costlier than the 7 days before or than the 23 days before them, so an
unfixed regression fails it for about two weeks: find the change that slowed it from the runs of
that group, and fix or revert it.

Its tests run with the unit tests: `uv run pytest tests/unit/scripts/test_ci_baseline.py`.

## create-ghe-environment

Creates a GitHub Enterprise Server (GHES) [pre-receive hook environment][ghe] containing GGShield.

To run this script you must have Docker installed. The script must be run on the same machine architecture as the GHES server on which the environment will be uploaded.

[ghe]: https://docs.github.com/en/enterprise-server@3.20/admin/policies/enforcing-policy-with-pre-receive-hooks/creating-a-pre-receive-hook-environment

## ci/contract_bench.py

Measures the contract tests with and without `--per-case-setup`, on the same checkout and binary.
Runs the suite `--repeat` times per mode and worker count (`0` is serial), interleaving the modes,
and reports per test: the CPU time of pytest and every process it started (with the number of
processes on Windows), the step wall time, and p50/p90 durations. It fails when the modes do not
run the same tests with the same outcomes and failures. Raw results go to `--out`.

```
uv run python scripts/ci/contract_bench.py --rust-bin "$VENV/bin/ggshield" --workers 0 4 --repeat 5
```

## ci/plan_checks.py

Plans the checks a pull request needs from its complete git diff, in report-only mode: the
`CI plan` workflow (`ci-plan.yml`) writes the plan to the job summary and to the `ci-plan`
artifact. The `CI gate` workflow computes it again (see `ci/ci_gate.py`). Each check has a stable ID (workflow, job and matrix
cell) and a decision: `run`, `reuse` (only with verified baseline evidence) or `inapplicable`
(draft or fork). Checks whose inputs did not change but that still run are reported as candidate
savings. Unknown files, workflow, dependency, toolchain, version or shared fixture changes, missing
history and planner errors all plan the full suite. The `ci:full` label (or `--force-full`)
forces a full plan; it never removes a check.

The workflow runs the copy of the planner from the base branch. On `pull_request` events the
workflow file itself comes from the pull request, so a gate that trusts the plan must compute it
again from a context the pull request cannot edit. Checks whose workflow path filter (`paths`,
`paths-ignore`) matches no changed file are `inapplicable`, as in the existing workflows.

Run it locally against a pull request event:

```
scripts/ci/plan_checks.py --event event.json --output plan.json
```

Test it (this also fails when a workflow job or matrix cell is missing from the inventory):

```
uv run pytest scripts/ci -p no:cacheprovider
```

To add a rule, add a line to `RULES` (first match wins), add a case to `NARROW_CASES` or
`FULL_CASES` in `test_plan_checks.py`, and bump `POLICY_VERSION`. To add a workflow job or matrix
cell, add it to `_inventory()` or `EXCLUDED`; mirror a pull request path filter in `TRIGGERS`. To disable planning, delete `ci-plan.yml` or
disable the `CI plan` workflow in the repository settings: nothing depends on it.

## ci/ci_gate.py

Decides the `CI passed` commit status of a pull request head, a required check of `main`.
The `CI gate` workflow (`ci-gate.yml`) runs on `workflow_run` each
time a watched workflow completes. That event runs the workflow and the scripts of the default
branch, so a pull request cannot change how it is judged. The job reads the API and fetches the
pull request commits; it never runs pull request code.

Each evaluation computes the plan again with `plan_checks.py` and reads the latest
`pull_request` run of each planned workflow for the head, with the jobs of its latest attempt.
Then, per planned check:

- `run`: passes only with exactly one job of that name that succeeded. A job still running is
  pending. A missing, duplicate, skipped, cancelled, timed out or failed job fails.
- `inapplicable` (draft, fork, path filter): permitted with the plan's reason, unless the job
  ran and did not succeed.
- `reuse`: permitted with the evidence run of the plan; fails without one.

A failed job outside the plan also fails the gate. A draft is never green. A `skip-changelog`
change newer than the latest `Changelog check` run is pending until that run repeats. When the
newest `Changelog check` run was cancelled, the gate judges the newest run that was not cancelled.
It fails and asks to re-run the cancelled run when someone changed `skip-changelog` and the judged
run failed or the label is off the pull request now. The gate
ignores the `ci:full` label, which starts no path-filtered workflow, and plans no dispatcher job
when the `GGSHIELD_CI_DISPATCHER` variable is `source`. Past 3,000 changed files, where GitHub stops
reading the diff, a path-filtered workflow that did not start is permitted only when no changed
file passes its filter. Pull requests sharing one
head get the worst of their states; a head with no open pull request gets no status. A missing workflow run
fails once every other run has completed. A malformed plan fails. Each evaluation first marks
the head pending, so a gate error never leaves an earlier success behind. The job summary lists
every decision with its job link and how to retry.

The workflow keeps one evaluation per head at a time (`cancel-in-progress: true`): a newer
evaluation cancels an older one, even one still waiting for a runner, and starts once it has
stopped. A cancelled evaluation leaves either the pending it posted first or its own verdict,
which only counts finished jobs; the newer one then marks the head pending again. Several gate
runs of one head, all cancelled but the last, are expected.

A run keeps the workflow file of its original event, even when re-run, so it lacks any job added to
that file on `main` after the run started. When a completed, uncancelled run lacks a planned job and
its workflow file changed on `main` after it started, the status description starts with
`CI changed on main since this run: update the branch to re-run CI`: push a commit or update the
branch rather than re-running jobs. The gate takes the time of the last `main` commit touching each
workflow file, merges included, from its own checkout.

Replay a pull request head (needs `GITHUB_TOKEN` with read access, and a clone that can fetch
`refs/pull/*`):

```
GITHUB_TOKEN=... scripts/ci/ci_gate.py --repo GitGuardian/ggshield --pr 1803 \
  --sha <head sha> --git-dir . --record gate.json
scripts/ci/ci_gate.py --repo GitGuardian/ggshield --sha <head sha> --snapshot gate.json
```

Test it with `uv run pytest scripts/ci -p no:cacheprovider`. To watch a new workflow, add its
`name:` to `ci-gate.yml`; to cover a new job, add its check to `plan_checks.py` and its job name
to `JOB_NAMES`. The tests fail when either is missing.

### Rollout and rollback

Rollout, with the legacy checks kept required until the last step:

1. Shadow week: compare `CI passed` with the legacy required checks on every pull request
   (the shadow section of `ci/ci_baseline.py report`). Investigate each difference, in particular `CI passed` green while a legacy
   check is red.
2. In the `main` branch protection, add `CI passed` to the required checks. Keep every legacy
   check required.
3. After a week with no unexplained difference, remove the legacy contexts that `CI passed`
   covers. Keep external security and review requirements.

Rollback, at any step: remove `CI passed` from the required checks and restore the legacy
contexts as they were. To stop the status, disable the `CI gate` workflow in the Actions
settings. Nothing else depends on it. To have gate runs of one head wait in line again instead
of replacing each other, set `cancel-in-progress: false` in `ci-gate.yml` and update
`test_newer_gate_evaluation_cancels_an_older_one_of_the_same_head` in `ci/test_ci_gate.py`,
which checks that setting.

## ci/replay.py

Replays recorded CI failures against `plan_checks.py` and `ci_gate.py`, offline. Each case is a
failed `CI` run of a pull request head, with the other workflows that failed on that head: its
changed paths, the failed jobs and steps of their first attempt, and the failing test IDs of
their logs. The fixture holds no log text.

For each failure, `check` asks whether the candidate plan runs a check that would see it: the
same job, or a job that also runs its failed step (the equivalence job for the Rust lint and
unit tests). It checks two plans: the plan of the change, and the
narrowest one, which reuses every check whose inputs did not change. Then the gate must fail on a
snapshot where those checks failed, and must never pass after a fault (missing job, uncovered
platform, duplicate job, stale plan, failed job planned as inapplicable, label change, unknown
diff, failures in two workflows, cancelled job). Failures with an external or flaky cause, from a
marker in the log lines of their failed steps, are listed apart and need no catch. A reproducible
failure that no plan catches, or a gate that passes once a failure is caught, fails the check.

```
scripts/ci/replay.py check scripts/ci/fixtures/replay-dec14-17.json
scripts/ci/replay.py check scripts/ci/fixtures/replay-dec14-17.json --live .  # compare with git
```

Recording reads the GitHub API once (under 150 calls for 16 runs, logs cached outside the
repository) and stops below 1,000 remaining calls:

```
GH_TOKEN=... scripts/ci/replay.py inventory --git-dir . --cache /tmp/ci-logs \
  --output scripts/ci/fixtures/replay-dec14-17.json
```

This checks planning and gating on real diffs; it does not run the tests again. Its tests run
with `uv run pytest scripts/ci -p no:cacheprovider`.

## ci/cache_prune.py

Used by `cache-prune.yml` after each push run of CI and Rust on main, and after each nightly
Packages run. Deletes the Actions cache entries of main that no run restores again: the older
generations of the Rust (`cargo-debug`, `cargo-release`), `pre-commit` and `grype-db` families,
once main has saved the current key of the same group. A group without its current key is left
alone, so a failed or running save never loses the previous generation. It reads one ref only,
and never touches pull request entries or other families.

```
GITHUB_TOKEN=... python3 scripts/ci/cache_prune.py --repo GitGuardian/ggshield --dry-run \
  --current "cargo-debug|=<hashFiles digest>" --current "grype-db-=$(date -u +%Y-%m-%d)"
```

The digest must be computed from the same files as the keys of `ci.yml` and `rust.yml`, which
a test checks. `--snapshot` reads a recorded `actions/caches` response instead of the API.
