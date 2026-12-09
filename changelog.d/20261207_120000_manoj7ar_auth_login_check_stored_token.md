### Fixed

- `ggshield auth login` no longer uses the API key from `GITGUARDIAN_API_KEY` in place of the stored token. It checks the stored token to decide whether ggshield is already authenticated: a revoked stored token now starts a new login, and an invalid environment API key no longer removes a valid stored token. The warning about missing scopes now checks the token that was just created.
