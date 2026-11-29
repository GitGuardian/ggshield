### Fixed

- `ggshield secret scan path`, `archive`, `pypi` and `docker` now skip executables and object files (ELF, Mach-O, PE and WebAssembly) even when their name has no known binary suffix, such as `python3.12` or `libfoo.so.1`. Previously ggshield read these files and tried to detect their encoding.
