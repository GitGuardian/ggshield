### Fixed

- `ggshield hmsl decrypt` now reports a clean error instead of crashing with a Python traceback on malformed input: a mapping file line that is not `<hash>:<name>`, an input line that is valid JSON but not an object, or an input payload that cannot be decrypted. Errors in the mapping file and in payloads name the invalid line.
