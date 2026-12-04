### Changed

- `ggshield secret scan docset` now runs in the native `ggshield` executable. It needs a version 2 config file and does not check for updates of ggshield. An invalid line of a docset file ends the scan before any content is sent, and the error names the line. With `--with-incident-details`, the JSON report shows more fields of each incident.
