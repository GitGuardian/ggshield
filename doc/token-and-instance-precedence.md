# Token and instance precedence

Each ggshield command that calls the GitGuardian API needs an instance and a token. ggshield picks the instance first, then a token for that instance. In both cases the first source that gives a value wins.

## Instance

```mermaid
flowchart TD
    A{"--instance option?"} -- No --> B{"GITGUARDIAN_INSTANCE set?"}
    B -- No --> C{"GITGUARDIAN_API_URL set?"}
    C -- No --> D{"instance key in the local .gitguardian.yaml?"}
    D -- No --> E{"instance key in the global .gitguardian.yaml?"}
    E -- No --> F{"Machine enrolled?"}
    F -- Yes --> G["Use the instance of the enrollment"]
    F -- No --> H["Use https://dashboard.gitguardian.com"]
    A -- Yes --> I["Use this instance"]
    B -- Yes --> I
    C -- Yes --> I
    D -- Yes --> I
    E -- Yes --> I
```

- `GITGUARDIAN_API_URL` holds the URL of the API. ggshield derives the dashboard URL from it.
- A variable in a `.env` file replaces the same variable of the process environment, except `PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES` and `DYLD_LIBRARY_PATH`, which ggshield ignores with a warning. See [Environment variables](https://docs.gitguardian.com/ggshield-docs/configuration#environment-variables).
- With `--config-path`, the named file replaces both the local and the global configuration file.

## Token

```mermaid
flowchart TD
    A{"GITGUARDIAN_API_KEY set?"} -- Yes --> K["Use GITGUARDIAN_API_KEY"]
    A -- No --> B{"Machine enrolled?"}
    B -- Yes --> C{"Machine access token enrolled with the selected instance?"}
    C -- Yes --> D{"Grants the scopes of the command?"}
    D -- Yes --> E{"Not expired and readable?"}
    E -- Yes --> M["Use the machine access token"]
    B -- No --> P{"Personal access token stored for the selected instance?"}
    C -- No --> P
    D -- No --> P
    E -- No --> P
    P -- Yes --> X{"Expired?"}
    X -- No --> U["Use the personal access token"]
    X -- Yes --> F1["Fail: log in again"]
    P -- No --> F2["Fail: no token"]
```

- `ggshield auth login` stores the personal access token, in the credential store of the operating system or in the ggshield configuration directory.
- ggshield does not try another token when the API rejects the one it picked. The command fails.

## Fleet deployments

On a fleet deployment, a device management tool runs `ggshield machine enroll` on each machine. The command stores a machine access token that all users of the machine share, together with its instance and its scopes. The diagrams above show the two effects of an enrollment:

- The instance of the enrollment replaces `https://dashboard.gitguardian.com` as the default instance.
- The machine access token comes before the personal access token. A user who needs a scope that the machine access token does not grant logs in with `ggshield auth login`, and ggshield uses the personal access token for these commands.

`GITGUARDIAN_API_KEY` and the instance settings still come first. When no token is available, the error says why ggshield skipped the machine access token.

### Commands of the Python implementation

ggshield is moving from Python to Rust. Commands that still run in Python do not read the machine access token, and do not use the instance of the enrollment as default. They use `GITGUARDIAN_API_KEY` or the personal access token. The following commands support machine access tokens:

- `ggshield secret scan pre-commit`
- `ggshield secret scan pre-push`
- `ggshield secret scan docset`
- `ggshield secret scan ai-hook`
- `ggshield honeytoken plant`
- `ggshield machine renew`

## Commands with other rules

| Command                                                        | Instance                                                                                                                                  | Token                                                                                     |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `ggshield auth login`, `ggshield quota`, `ggshield api-status` | As above                                                                                                                                  | `GITGUARDIAN_API_KEY` or the personal access token, never the machine access token        |
| `ggshield auth logout`                                         | As above                                                                                                                                  | The stored personal access token only                                                     |
| `ggshield machine enroll`                                      | As above, without `.env` files and without the `instance` key of the local `.gitguardian.yaml`                                            | `GITGUARDIAN_ENROLLMENT_TOKEN`, a service account token with the `endpoints:enroll` scope |
| `ggshield machine renew`                                       | Same as `ggshield machine enroll`                                                                                                         | The machine access token only                                                             |
| Other `ggshield machine` commands                              | As above, without the `instance` key of the local `.gitguardian.yaml`. Only the `.env` file that `GITGUARDIAN_DOTENV_PATH` names is read. | As above                                                                                  |
| `ggshield secret scan ai-hook`                                 | As above, without the `--instance` option                                                                                                 | As above, with the `scan` scope                                                           |

The machine commands also ignore the `insecure` key of the local `.gitguardian.yaml`. This way a cloned repository cannot choose where a machine sends its data, nor turn off the certificate check.
