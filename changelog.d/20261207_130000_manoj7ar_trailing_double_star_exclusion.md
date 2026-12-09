### Changed

- Exclusion patterns ending in `/**` (in `secret.ignored_paths`, `paths-ignore` or `--exclude`) now exclude every file inside the directory, including files in its subdirectories, as in `.gitignore`. Files in subdirectories of these patterns, such as `tests/**` or `docs/**`, are no longer scanned. Before, these patterns only excluded files directly inside the directory whose name had at least 2 characters.
- `ggshield secret scan ai-hook` and the check that a directory given to `ggshield secret scan path` is not ignored now test exclusion patterns against the path relative to the project, so a directory above the project, such as `/tmp` for `tmp/**`, no longer excludes the project's files.
