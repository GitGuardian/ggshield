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
