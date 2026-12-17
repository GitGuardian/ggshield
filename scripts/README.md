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
the rate limit to reset when it runs out. `--keep-remaining N` waits for the next window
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

Its tests run with the unit tests: `uv run pytest tests/unit/scripts/test_ci_baseline.py`.

## create-ghe-environment

Creates a GitHub Enterprise Server (GHES) [pre-receive hook environment][ghe] containing GGShield.

To run this script you must have Docker installed. The script must be run on the same machine architecture as the GHES server on which the environment will be uploaded.

[ghe]: https://docs.github.com/en/enterprise-server@3.20/admin/policies/enforcing-policy-with-pre-receive-hooks/creating-a-pre-receive-hook-environment
