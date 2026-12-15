### Changed

- Exclusion patterns ending in `/**` (in `secret.ignored_paths`, `paths-ignore` or `--exclude`) now exclude every file inside the directory, including files in its subdirectories, as in `.gitignore`. Files in subdirectories of these patterns, such as `tests/**` or `docs/**`, are no longer scanned. Before, these patterns only excluded files directly inside the directory whose name had at least 2 characters.
- `ggshield secret scan ai-hook`, `ggshield secret scan path`, `ggshield secret scan archive` and `ggshield secret scan pypi` now test exclusion patterns against the path relative to the project (for `archive` and `pypi`, relative to the extracted files), so a directory above the project, such as `/tmp` for `tmp/**`, no longer excludes the project's files.
