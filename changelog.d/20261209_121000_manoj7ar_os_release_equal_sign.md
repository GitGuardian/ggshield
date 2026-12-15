### Fixed

- On Linux, ggshield now reads the OS name and version from `/etc/os-release` when a value in this file contains `=`, such as a URL with a query string. Before, ggshield reported the OS as `linux` with an `unknown` version.
