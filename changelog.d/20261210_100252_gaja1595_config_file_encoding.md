### Fixed

- On Windows, configuration files are now read as UTF-8 instead of the system code page. Non-ASCII values such as `ignored_paths: ["Données/**"]` are no longer garbled, characters such as `名` no longer make every command fail, and a file saved with a UTF-8 BOM no longer has its settings ignored. Patterns that `ggshield secret ignore` already saved garbled must be fixed by hand.
- A configuration file that is not valid UTF-8 is now reported as "not a valid YAML file", with its path. Save such files as UTF-8.
