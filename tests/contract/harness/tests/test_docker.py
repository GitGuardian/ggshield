"""Tests of the Docker images a test describes as text (no ggshield involved)."""

import gzip
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path
from uuid import uuid4

import pytest

from tests.contract.harness import docker


def _write_image(folder: Path, image_yaml: str, files: dict) -> Path:
    folder.mkdir(parents=True)
    (folder / "image.yaml").write_text(image_yaml)
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return folder


IMAGE_YAML = """
tag: ggshield-contract/app:{{run_id}}
config:
  Env: [TOKEN=abc]
history:
  - created_by: COPY app /app
    layer: app
  - created_by: ENV TOKEN=abc
"""


def _expand(text: str) -> str:
    return text.replace("{{run_id}}", "1234")


def test_image_is_packed_as_docker_save_writes_it(tmp_path: Path) -> None:
    """
    GIVEN an image with a layer and an empty build step
    WHEN it is packed
    THEN the archive holds the manifest, the config and the layer, whose ID is
    the hash of the layer archive, and the empty step is an empty layer
    """
    folder = _write_image(tmp_path / "app", IMAGE_YAML, {"app/app/conf.env": "A=1\n"})

    tag, archive = docker.pack(folder, _expand)

    assert tag == "ggshield-contract/app:1234"
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        manifest = json.load(tar.extractfile("manifest.json"))[0]
        config = json.load(tar.extractfile(manifest["Config"]))
        (layer_name,) = manifest["Layers"]
        layer = tar.extractfile(layer_name).read()
    assert manifest["RepoTags"] == ["ggshield-contract/app:1234"]
    assert config["config"] == {"Env": ["TOKEN=abc"]}
    assert config["rootfs"]["diff_ids"] == [
        "sha256:" + hashlib.sha256(layer).hexdigest()
    ]
    assert [entry.get("empty_layer", False) for entry in config["history"]] == [
        False,
        True,
    ]
    with tarfile.open(fileobj=io.BytesIO(layer)) as tar:
        assert tar.getnames() == ["app/conf.env"]


def test_packing_gives_the_same_bytes_every_time(tmp_path: Path) -> None:
    """
    GIVEN the same image described in two folders, written at different times
    WHEN both are packed
    THEN the archives are identical, so layer IDs never change
    """
    first = _write_image(tmp_path / "a", IMAGE_YAML, {"app/app/conf.env": "A=1\n"})
    second = _write_image(tmp_path / "b", IMAGE_YAML, {"app/app/conf.env": "A=1\n"})
    (second / "app/app/conf.env").touch()

    assert docker.pack(first, _expand) == docker.pack(second, _expand)


def test_gzipped_layer_keeps_its_id(tmp_path: Path) -> None:
    """
    GIVEN the same image with a plain and a gzipped layer
    WHEN both are packed
    THEN the layer is stored gzipped, and its ID does not change
    """
    files = {"app/app/conf.env": "A=1\n"}
    plain = _write_image(tmp_path / "plain", IMAGE_YAML, files)
    gzipped = _write_image(
        tmp_path / "gzipped",
        IMAGE_YAML.replace("layer: app", "layer: app\n    gzip: true"),
        files,
    )

    contents = []
    for folder in (plain, gzipped):
        _, archive = docker.pack(folder, _expand)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            manifest = json.load(tar.extractfile("manifest.json"))[0]
            config = tar.extractfile(manifest["Config"]).read()
            contents.append((config, tar.extractfile(manifest["Layers"][0]).read()))

    (plain_config, plain_layer), (gzipped_config, gzipped_layer) = contents
    assert gzip.decompress(gzipped_layer) == plain_layer
    assert gzipped_config == plain_config


def test_whole_archive_is_gzipped(tmp_path: Path) -> None:
    """
    GIVEN an image with `gzip: true` at the top
    WHEN it is packed
    THEN the archive is the plain one, gzipped
    """
    files = {"app/app/conf.env": "A=1\n"}
    plain = _write_image(tmp_path / "plain", IMAGE_YAML, files)
    gzipped = _write_image(tmp_path / "gzipped", IMAGE_YAML + "gzip: true\n", files)

    _, plain_archive = docker.pack(plain, _expand)
    _, gzipped_archive = docker.pack(gzipped, _expand)

    assert gzip.decompress(gzipped_archive) == plain_archive


def test_manifest_is_left_out(tmp_path: Path) -> None:
    """
    GIVEN an image with `manifest: false`
    WHEN it is packed
    THEN the archive holds the config and the layer only
    """
    folder = _write_image(
        tmp_path / "app", IMAGE_YAML + "manifest: false\n", {"app/conf.env": "A=1\n"}
    )

    _, archive = docker.pack(folder, _expand)

    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        names = tar.getnames()
    assert len(names) == 2
    assert "manifest.json" not in names


@pytest.mark.parametrize(
    ("image_yaml", "message"),
    [
        ("tag: app\nhistory: [{layer: app}]", "`tag` must be a string with a tag"),
        ("tag: app:v1\nhistory: []", "`history` must be a non-empty list"),
        (
            "tag: app:v1\nhistory: [{layer: missing}]",
            "history step 0: `layer` must name a folder",
        ),
        ("tag: app:v1\nhistory: [{run: x}]", "history step 0: unknown keys ['run']"),
        (
            "tag: app:v1\nhistory: [{gzip: true}]",
            "history step 0: `gzip` needs a `layer`",
        ),
        (
            "tag: app:v1\nmanifest: 1\nhistory: [{layer: app}]",
            "`manifest` must be true or false",
        ),
    ],
)
def test_invalid_image_is_reported(
    tmp_path: Path, image_yaml: str, message: str
) -> None:
    folder = _write_image(tmp_path / "app", image_yaml, {"app/conf.env": "A=1\n"})

    with pytest.raises(
        docker.ImageError, match="image.yaml: " + message.replace("[", r"\[")
    ):
        docker.pack(folder, _expand)


def test_daemon_is_asked_with_the_environment_of_the_sandbox(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    GIVEN a daemon that only answers with the developer's TLS variables
    WHEN the harness looks for a daemon
    THEN it asks without them, as the sandbox will, and gives a skip reason
    """
    host = "tcp://docker.example.com:2376"
    monkeypatch.setenv("DOCKER_HOST", host)
    monkeypatch.setenv("DOCKER_TLS_VERIFY", "1")
    monkeypatch.setenv("HOME", "/home/developer")
    monkeypatch.setattr(docker, "real_docker", lambda: "docker")
    envs = []

    def run_docker(argv, env=None):
        envs.append(env)
        answers = "DOCKER_TLS_VERIFY" in env
        return subprocess.CompletedProcess(argv, 0 if answers else 1, "linux\n", "")

    monkeypatch.setattr(docker, "_run_docker", run_docker)

    # __wrapped__: without the cache of the session
    found, reason = docker.daemon.__wrapped__()

    assert found is None
    assert reason == f"no Docker daemon answers at {host} with only DOCKER_HOST set"
    (env,) = envs
    assert env["DOCKER_HOST"] == host
    assert env["HOME"] != "/home/developer"


def test_packed_image_is_saved_back_by_docker(tmp_path: Path) -> None:
    """
    GIVEN a packed image
    WHEN docker loads it, then saves it
    THEN the saved image has the same layer IDs
    """
    host, reason = docker.daemon()
    if reason is not None:
        pytest.skip(f"needs Docker: {reason}")
    unique = _write_image(
        tmp_path / "unique",
        IMAGE_YAML.replace("{{run_id}}", uuid4().hex[:12]),
        {"app/app/conf.env": "A=1\n"},
    )
    tag, archive = docker.pack(unique, _expand)
    (tmp_path / "image.tar").write_bytes(archive)
    env = {"DOCKER_HOST": host, "PATH": "/usr/bin:/bin:/usr/local/bin"}
    real = docker.real_docker()
    try:
        subprocess.run(
            [real, "load", "-q", "-i", str(tmp_path / "image.tar")],
            check=True,
            capture_output=True,
            env=env,
        )
        subprocess.run(
            [real, "save", tag, "-o", str(tmp_path / "saved.tar")],
            check=True,
            capture_output=True,
            env=env,
        )
    finally:
        docker.remove_images([tag], env)

    with tarfile.open(tmp_path / "saved.tar") as tar:
        manifest = json.load(tar.extractfile("manifest.json"))[0]
        config = json.load(tar.extractfile(manifest["Config"]))
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        manifest = json.load(tar.extractfile("manifest.json"))[0]
        packed = json.load(tar.extractfile(manifest["Config"]))
    assert config["rootfs"]["diff_ids"] == packed["rootfs"]["diff_ids"]
