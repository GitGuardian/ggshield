### Fixed

- Exclusion patterns ending in `/**` (in `secret.ignored_paths`, `paths-ignore` or `--exclude`) now exclude every file inside the directory, including files in subdirectories, as in `.gitignore`. Before, they only excluded files directly inside the directory whose name had at least 2 characters.
