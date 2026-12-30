### Fixed

- `ggshield secret scan` no longer cuts lines that contain a form feed or another
  Unicode line separator when it scans merge commits. The first characters after the
  separator were removed, so a secret there could be missed, and the reported line
  numbers were wrong.
