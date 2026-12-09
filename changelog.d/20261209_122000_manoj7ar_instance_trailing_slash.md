### Fixed

- ggshield now finds the token of the instance set in the `instance` key of the configuration file when this URL and the one saved by `ggshield auth login` differ only by a trailing slash, for example after `ggshield config set instance https://dashboard.gitguardian.com/`. Before, commands failed with "Unknown instance".
