### Fixed

- `ggshield auth login` no longer says ggshield is already authenticated when the stored token has been revoked but `GITGUARDIAN_API_KEY` is set: it now checks the stored token instead of the API key from the environment, and starts a new login if the stored token is no longer valid.
