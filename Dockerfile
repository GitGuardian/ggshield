# Four stages:
# - `uv` is just a pinned image to copy the binary out of (it builds nothing)
# - `rust` is just a pinned image to copy the Rust toolchain out of
# - `builder-py` builds ggshield, Rust included, and installs the dependencies
# - `build` is the image we publish.
# The split exists because uv is a 44MB binary: copying only
# the resulting virtualenv into a clean image keeps uv and the sources out of
# what ships.
# Pattern from uv's Docker integration guide:
# https://docs.astral.sh/uv/guides/integration/docker/

# uv, as its own stage rather than an inline `COPY --from=ghcr.io/...`:
# Dependabot's docker ecosystem only parses `FROM` lines, so this is what lets
# it keep the version below updated.
# Pinned by digest as well as by tag, since a tag can be moved to a different commit.
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS rust

# Debian version explicitly specified: should remain the same for the rust
# and the build layers, to avoid compatibility issues with glibc.
# Pinned by digest, not just by tag: a tag is a mutable pointer that can be
# repushed to different content, so the digest is what makes a rebuild resolve
# to the same interpreter every time. Bumped by Dependabot (docker ecosystem).
# `builder-py` and `build` stay on the same base image: see UV_PYTHON_DOWNLOADS
# below.
FROM python:3.10.22-slim-trixie@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d AS builder-py

COPY --from=uv /uv /usr/local/bin/uv

RUN pip install requests

RUN \
    apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:$PATH

# Use the base image's interpreter rather than one uv downloads: the venv
# records an absolute interpreter path in pyvenv.cfg, so `builder` and `build`
# have to agree on it.
ENV UV_PYTHON_DOWNLOADS=0
# Ship .pyc files: without them every `ggshield` invocation in a fresh
# container recompiles, which measured ~0.2s slower on `--version` alone.
ENV UV_COMPILE_BYTECODE=1
ENV GGSHIELD_BUILD_RUST=1

# Must match the runtime path exactly -- console scripts get an absolute
# shebang (`#!/app/.venv/bin/python3`), so a venv built elsewhere and copied
# to /app/.venv would point at an interpreter that is not there.
WORKDIR /app

COPY . .

# --locked installs exactly what the lock pins and fails if the lock is out of step
# rather than silently re-resolving.
# --no-dev keeps the test and dev groups out of a release image.
# --no-editable so the venv holds a real copy rather than pointing back at
# /app, which does not exist in the runtime stage.
RUN uv sync --locked --no-dev --no-editable

FROM python:3.10.22-slim-trixie@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d AS build

LABEL maintainer="GitGuardian SRE Team <support@gitguardian.com>"

ENV LC_ALL=C.UTF-8
ENV LANG=C.UTF-8
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONFAULTHANDLER=1
ENV PATH=/app/.venv/bin:$PATH

WORKDIR /app

RUN \
    apt-get update \
    && apt-get dist-upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends git openssh-client \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# this avoid compiling the stdlib at runtime
RUN python -m compileall -q -j0 "$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')"

# The environment only. ggshield is installed inside it, so the sources are
# not needed at runtime.
COPY --from=builder-py /app/.venv /app/.venv

# actions/secret/action.yml runs /app/docker/actions-secret-entrypoint.sh, so
# the image must carry it.
COPY docker ./docker

COPY LICENSE ./

WORKDIR /data
VOLUME [ "/data" ]

CMD ["ggshield"]
