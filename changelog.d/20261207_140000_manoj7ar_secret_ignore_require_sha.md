### Fixed

- `ggshield secret ignore --name NAME` without a `SECRET_SHA` now fails with a usage error. Before, it added an ignored match with no `match` value to `.gitguardian.yaml`, and every following ggshield command failed to load this invalid config file.
