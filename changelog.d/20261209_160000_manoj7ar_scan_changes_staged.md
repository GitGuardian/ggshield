### Fixed

- `ggshield secret scan changes` scans the staged changes again, as its help says. Since ggshield 1.33.0, it only scanned the commits between the default branch and `HEAD`, so a secret in a staged change was not reported.
