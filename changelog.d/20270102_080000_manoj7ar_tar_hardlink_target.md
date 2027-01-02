### Fixed

- When checking a tar archive, ggshield now reads the target of a hard link from the root of the archive, as tar does, instead of from the directory of the link. An archive with a hard link in a subdirectory whose target is outside the archive, such as `a/b/link` pointing to `../outside`, is now rejected as unsafe.
