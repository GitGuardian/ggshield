### Fixed

- Dashboard and API URLs with several trailing slashes, such as `https://api.gitguardian.com//` or `https://api.gitguardian.com//v1/`, are now accepted. Before, they failed with `got an unexpected path`.
