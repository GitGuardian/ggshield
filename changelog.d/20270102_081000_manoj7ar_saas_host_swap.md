### Fixed

- Converting between the dashboard and API URLs of a SaaS instance with a prefixed host now only changes the start of the host. Before, `https://api-rapid.gitguardian.com` was converted to `https://dashboard-rdashboardd.gitguardian.com`.
- `http://127.0.0.1` is now accepted in API URLs, such as `GITGUARDIAN_API_URL`, like `http://localhost`.
- Plain HTTP dashboard and API URLs are now only accepted if the host is exactly `localhost` or `127.0.0.1`. Before, a host that only starts with one of these names was accepted too.
