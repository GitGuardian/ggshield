### Fixed

- `endpoint_registration: no` (and `off`) in `.gitguardian.yaml` now turns endpoint registration off in the Rust version, as it does in the Python version. The other YAML 1.1 boolean words (`yes`, `on`, `y`, `n`) are also read as booleans for config flags.
