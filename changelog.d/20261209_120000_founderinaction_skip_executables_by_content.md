### Fixed

- `ggshield secret scan path`, `archive`, `pypi` and `docker` now skip executables and libraries (ELF, Mach-O, PE and WebAssembly) even when their name has no binary extension, for example `python3.12` or `libfoo.so.1`. Before, only the extension was checked, so these files were read and went through encoding detection.
