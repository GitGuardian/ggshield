"""Docker images for `secret scan docker`, which runs the real `docker` command,
and `secret scan docker-archive`, which reads the archive itself.

A test describes each image as text, in `images/<name>/image.yaml`:

    tag: ggshield-contract/secret-in-layer:v1   # placeholders expanded
    config:                       # optional; the image config's `config` (Env...)
      Env: [TOKEN=...]
    history:                      # one entry per build step, oldest first
      - created_by: COPY app /app # optional; the build command, `created_by`
        layer: app                # the folder images/<name>/app/ holds its files
        gzip: true                # optional; the layer is stored gzipped
      - created_by: ENV TOKEN=... # no `layer`: an empty layer, as ENV makes
    gzip: true                    # optional; the whole archive is gzipped
    manifest: false               # optional; the archive has no manifest.json

Before setup, the harness packs each image into `{{tmp}}/images/<name>.tar`, in
the format `docker save` writes and `docker load` reads. Files get fixed
modes, owners and dates, so the layer IDs (`sha256:...`), which ggshield prints
and sends to the API, are the same on every run and machine. Setup then loads
it with `[docker, load, -i, '{{tmp}}/images/<name>.tar']`, or, to test the
pull of a missing image, a `docker` stub in work/ loads it instead of a
registry.

`secret scan docker-archive` is given `{{tmp}}/images/<name>.tar` directly: its
tests need no docker, and run everywhere.

The tests of `secret scan docker` need a daemon that runs Linux containers: they are skipped
elsewhere (macOS and Windows CI runners). A sandboxed HOME hides the docker
context of the developer, so the daemon's address is passed in DOCKER_HOST.
"""

from __future__ import annotations

import functools
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml

from .environment import inherited_env
from .files import read_utf8


IMAGES_FOLDER = "images"
IMAGE_FILE = "image.yaml"

# The date of every build step, as git commits get (environment.py)
_CREATED = "2026-01-01T00:00:00Z"

_IMAGE_KEYS = {"tag", "config", "history", "gzip", "manifest"}
_STEP_KEYS = {"created_by", "layer", "gzip"}


class ImageError(Exception):
    """An image.yaml is invalid."""


def real_docker() -> Optional[str]:
    """The `docker` executable, for a stub that hands it what it does not fake
    (shown as `{{docker}}`)."""
    return shutil.which("docker")


@functools.lru_cache(maxsize=None)
def daemon() -> Tuple[Optional[str], Optional[str]]:
    """(DOCKER_HOST for the sandbox, None) when a daemon runs Linux containers,
    else (None, why the tests are skipped). Asked once per session."""
    docker = real_docker()
    if docker is None:
        return None, "docker is not installed"
    host = os.environ.get("DOCKER_HOST")
    if not host:
        # The current context (OrbStack, Colima, Docker Desktop...), which the
        # sandboxed HOME hides
        proc = _run_docker(
            [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
        )
        host = proc.stdout.strip() if proc and proc.returncode == 0 else ""
    if not host:
        return None, "no docker context gives the daemon's address"
    # Asked as the sandbox will: a daemon that needs more than DOCKER_HOST (TLS
    # variables, certificates in ~/.docker) is skipped, instead of failing setup
    with tempfile.TemporaryDirectory() as home:
        proc = _run_docker(
            [docker, "info", "--format", "{{.OSType}}"],
            {
                **inherited_env(),
                "HOME": home,
                "USERPROFILE": home,
                "DOCKER_HOST": host,
            },
        )
    if proc is None or proc.returncode != 0:
        return None, f"no Docker daemon answers at {host} with only DOCKER_HOST set"
    if proc.stdout.strip() != "linux":
        return None, "the Docker daemon does not run Linux containers"
    return host, None


def _run_docker(
    argv: List[str], env: Optional[Dict[str, str]] = None
) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(argv, capture_output=True, text=True, env=env, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None


def pack_images(
    test_folder: Path, destination: Path, expand: Callable[[str], str]
) -> List[str]:
    """Pack each image of the test into `destination`/<name>.tar; their tags."""
    images = test_folder / IMAGES_FOLDER
    if not images.is_dir():
        return []
    destination.mkdir()
    tags = []
    for folder in sorted(path for path in images.iterdir() if path.is_dir()):
        tag, archive = pack(folder, expand)
        (destination / f"{folder.name}.tar").write_bytes(archive)
        tags.append(tag)
    return tags


def pack(folder: Path, expand: Callable[[str], str]) -> Tuple[str, bytes]:
    """(tag, archive) of the image described by `folder`/image.yaml."""
    description = load(folder / IMAGE_FILE, expand)
    layers: List[Tuple[str, bytes]] = []  # (diff_id, layer archive)
    history: List[Dict[str, Any]] = []
    for step in description["history"]:
        entry: Dict[str, Any] = {"created": _CREATED}
        if "created_by" in step:
            entry["created_by"] = step["created_by"]
        if "layer" in step:
            layer = _archive(_layer_files(folder / step["layer"]))
            # The ID is the hash of the layer before compression
            diff_id = "sha256:" + hashlib.sha256(layer).hexdigest()
            layers.append((diff_id, _gzip(layer) if step.get("gzip") else layer))
        else:
            entry["empty_layer"] = True
        history.append(entry)
    # The key order of the images BuildKit makes: ggshield sends the config in the
    # order of the archive, and the line numbers it prints depend on it
    config = _json(
        {
            "architecture": "amd64",
            "config": description.get("config") or {},
            "created": _CREATED,
            "history": history,
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [diff for diff, _ in layers]},
        }
    )
    config_name = hashlib.sha256(config).hexdigest() + ".json"
    layer_names = [f"{diff[len('sha256:'):]}/layer.tar" for diff, _ in layers]
    manifest = _json(
        [
            {
                "Config": config_name,
                "RepoTags": [description["tag"]],
                "Layers": layer_names,
            }
        ]
    )
    files = [
        (config_name, config),
        *((name, layer) for name, (_, layer) in zip(layer_names, layers)),
    ]
    if description.get("manifest", True):
        files.append(("manifest.json", manifest))
    archive = _archive(files)
    if description.get("gzip"):
        archive = _gzip(archive)
    return description["tag"], archive


def load(path: Path, expand: Callable[[str], str]) -> Dict[str, Any]:
    if not path.is_file():
        raise ImageError(f"{path} is missing")
    data = yaml.safe_load(expand(read_utf8(path)))
    errors = _validate(data, path.parent)
    if errors:
        raise ImageError("\n".join(f"{path}: {error}" for error in errors))
    return data


def _validate(data: Any, folder: Path) -> List[str]:
    if not isinstance(data, dict):
        return ["must be a mapping with `tag` and `history` keys"]
    errors = []
    if unknown := set(data) - _IMAGE_KEYS:
        errors.append(f"unknown keys {sorted(unknown)}")
    if not isinstance(data.get("tag"), str) or ":" not in data["tag"]:
        errors.append("`tag` must be a string with a tag, like `name:v1`")
    if not isinstance(data.get("config", {}), dict):
        errors.append("`config` must be a mapping")
    for key in ("gzip", "manifest"):
        if not isinstance(data.get(key, False), bool):
            errors.append(f"`{key}` must be true or false")
    history = data.get("history")
    if not isinstance(history, list) or not history:
        return errors + ["`history` must be a non-empty list"]
    for index, step in enumerate(history):
        if not isinstance(step, dict):
            errors.append(f"history step {index} must be a mapping")
            continue
        if unknown := set(step) - _STEP_KEYS:
            errors.append(f"history step {index}: unknown keys {sorted(unknown)}")
        if "created_by" in step and not isinstance(step["created_by"], str):
            errors.append(f"history step {index}: `created_by` must be a string")
        if not isinstance(step.get("gzip", False), bool):
            errors.append(f"history step {index}: `gzip` must be true or false")
        elif "gzip" in step and "layer" not in step:
            errors.append(f"history step {index}: `gzip` needs a `layer`")
        layer = step.get("layer")
        if layer is not None and (
            not isinstance(layer, str) or not (folder / layer).is_dir()
        ):
            errors.append(
                f"history step {index}: `layer` must name a folder next to"
                f" {IMAGE_FILE}, got {layer!r}"
            )
    return errors


def _layer_files(folder: Path) -> List[Tuple[str, bytes]]:
    """The files of a layer, by their path in the image, in a stable order."""
    return [
        (path.relative_to(folder).as_posix(), path.read_bytes())
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    ]


def _archive(files: List[Tuple[str, bytes]]) -> bytes:
    """A tar of regular files: fixed modes, owners and dates, so the same
    files always give the same bytes."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _gzip(data: bytes) -> bytes:
    """`data` gzipped with a fixed date, so it always gives the same bytes."""
    return gzip.compress(data, mtime=0)


def _json(value: Any) -> bytes:
    """Compact JSON, in the order of the keys (for `config`, as in image.yaml)."""
    return json.dumps(value, separators=(",", ":")).encode()


def remove_images(tags: List[str], env: Dict[str, str]) -> None:
    """Remove the tags a run made unique (`{{run_id}}`), so they do not pile
    up in the daemon. Fixed tags stay: a parallel run may be using them."""
    docker = real_docker()
    if docker and tags:
        _run_docker([docker, "rmi", "--force", *tags], env)
