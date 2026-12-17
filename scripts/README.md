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

## ci/plan_checks.py

Plans the checks a pull request needs from its complete git diff, in report-only mode: the
`CI plan` workflow (`ci-plan.yml`) writes the plan to the job summary and to the `ci-plan`
artifact, and no other workflow reads it. Each check has a stable ID (workflow, job and matrix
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
