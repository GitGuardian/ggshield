### Fixed

- In a repository without a remote, `ggshield secret scan changes` now compares `HEAD` with the branch set in the `init.defaultBranch` key of the user git configuration, or with `master` if this key is not set, as git does. Before, ggshield did not read the user git configuration, so the command failed with `Command '[...]' returned non-zero exit status 1` unless the key was set in the repository configuration. If that branch does not exist, the command stops with an error instead of scanning no commits.
