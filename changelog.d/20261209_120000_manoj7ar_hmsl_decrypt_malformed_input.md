### Fixed

- `ggshield hmsl decrypt` now reports an error naming the invalid line when the mapping file has a line that is not `<hash>:<name>`, and reports "Invalid format in input file." when an input line is valid JSON but not an object. Before, it crashed with a Python traceback.
