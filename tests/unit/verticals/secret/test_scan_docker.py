import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Dict, List
from unittest.mock import patch

import click
import pytest

from ggshield.core.errors import UnexpectedError
from ggshield.core.scan import File
from ggshield.verticals.secret.docker import (
    DockerImage,
    InvalidDockerArchiveException,
    LayerInfo,
    docker_pull_image,
    docker_save_to_tmp,
)
from tests.unit.conftest import (
    DOCKER__INCOMPLETE_MANIFEST_EXAMPLE_PATH,
    DOCKER_EXAMPLE_LAYER_FILES,
    DOCKER_EXAMPLE_PATH,
    DOCKER_EXAMPLE_TAR_GZ_LAYER_PATH,
)


class ManifestMock:
    def read(self, amount: int = None) -> bytes:
        return b'[{"Config": "8b907fee27ad927c595fcf873c8256796cab27e7a3fb4bf3952308a76ad791c4.json"}]'


class TarMock:
    def __init__(self, members: Dict[str, str], *args, **kwargs):
        self.members = members

    def extractfile(self, member: str):
        if "8b907fee27ad927c595fcf873c8256796cab27e7a3fb4bf3952308a76ad791c4" in member:
            return None
        return self.members.get(member, None)

    def getmember(self, member: str):
        return member if self.members.get(member, None) else None


class TestDockerScan:
    @pytest.mark.parametrize(
        ["op", "want"],
        [
            pytest.param(
                "/bin/sh -c #(nop) COPY dir:xxx in / ",
                True,
            ),
            pytest.param("/bin/sh -c #(nop) ADD dir:xxx in / ", True),
            pytest.param(
                '/bin/sh -c #(nop)  CMD ["/usr/bin/bash"',
                False,
            ),
        ],
    )
    def test_should_scan_layer(self, op: str, want: bool):
        layer_info = LayerInfo(filename="dummy", command=op, diff_id="sha256:1234")
        assert layer_info.should_scan() is want

    @pytest.mark.parametrize(
        ["members", "match"],
        [
            pytest.param({}, "No manifest file found."),
            pytest.param(
                {"manifest.json": ManifestMock()},
                "No config file found.",
            ),
            pytest.param(
                {
                    "manifest.json": ManifestMock(),
                    "8b907fee27ad927c595fcf873c8256796cab27e7a3fb4bf3952308a76ad791c4.json": "layer file",  # noqa: E501
                },  # noqa: E501
                "Config file could not be extracted.",
            ),
        ],
    )
    def test_get_config(self, members, match):
        tarfile = TarMock(members)
        with pytest.raises(InvalidDockerArchiveException, match=match):
            DockerImage(Path("dummy"), tarfile)

    @pytest.mark.parametrize(
        "image_path",
        [
            DOCKER_EXAMPLE_PATH,
            DOCKER__INCOMPLETE_MANIFEST_EXAMPLE_PATH,
            # 1 of the layers contains a tar.gz file -> extraction should work
            DOCKER_EXAMPLE_TAR_GZ_LAYER_PATH,
        ],
    )
    def test_docker_archive(self, image_path: Path):
        with DockerImage.open(image_path) as image:
            # IDs for non-empty layers
            layer_ids: List[str] = []
            # Files for non-empty layers
            layer_files: List[List[File]] = []

            # Fill layer_ids and layer_files
            for info in image.layer_infos:
                if files := list(image.get_layer_scannables(info, set())):
                    layer_ids.append(info.diff_id)
                    layer_files.append(files)

            assert layer_ids == list(DOCKER_EXAMPLE_LAYER_FILES)

            for files, expected_content_dict in zip(
                layer_files, DOCKER_EXAMPLE_LAYER_FILES.values()
            ):
                content_dict = {x.path.as_posix(): x.content for x in files}
                assert content_dict == expected_content_dict


DOCKER_TIMEOUT = 12


class TestDockerPull:
    def test_docker_pull_image_success(self):
        with patch("subprocess.run") as call:
            docker_pull_image("ggshield-non-existant", DOCKER_TIMEOUT)
            call.assert_called_once_with(
                ["docker", "pull", "ggshield-non-existant"],
                check=True,
                stdout=sys.stderr,
                stderr=sys.stderr,
                timeout=DOCKER_TIMEOUT,
            )

    def test_docker_pull_image_non_exist(self):
        with patch(
            "subprocess.run", side_effect=subprocess.CalledProcessError(1, cmd=[])
        ):
            with pytest.raises(
                click.UsageError,
                match='Image "ggshield-non-existant" not found',
            ):
                docker_pull_image("ggshield-non-existant", DOCKER_TIMEOUT)

    def test_docker_pull_image_timeout(self):
        with patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=[], timeout=DOCKER_TIMEOUT),
        ):
            with pytest.raises(
                UnexpectedError,
                match='docker pull ggshield-non-existant" timed out',
            ):
                docker_pull_image("ggshield-non-existant", DOCKER_TIMEOUT)

    def test_docker_pull_image_platform_fallback(self):
        with (
            patch(
                "subprocess.run", side_effect=subprocess.CalledProcessError(1, cmd=[])
            ) as call,
            pytest.raises(
                click.UsageError,
                match='Image "ggshield-non-existant" not found',
            ),
        ):
            docker_pull_image("ggshield-non-existant", DOCKER_TIMEOUT)
            call.assert_called_once_with(
                ["docker", "pull", "ggshield-non-existant", "--platform=linux/amd64"],
                check=True,
                stdout=sys.stderr,
                stderr=sys.stderr,
                timeout=DOCKER_TIMEOUT,
            )


class TestDockerSave:
    TMP_ARCHIVE = Path("/tmp/as/archive.tar")

    def test_docker_save_image_success(self):
        with patch("subprocess.run") as call:
            docker_save_to_tmp(
                "ggshield-non-existant", self.TMP_ARCHIVE, DOCKER_TIMEOUT
            )
            call.assert_called_once_with(
                [
                    "docker",
                    "save",
                    "ggshield-non-existant:latest",
                    "-o",
                    str(self.TMP_ARCHIVE),
                ],
                check=True,
                stderr=subprocess.PIPE,
                stdout=sys.stderr,
                timeout=DOCKER_TIMEOUT,
            )

    def test_docker_save_image_does_not_exist(self):
        with patch(
            "subprocess.run",
            side_effect=subprocess.CalledProcessError(
                1, cmd=[], stderr=b"reference does not exist"
            ),
        ):
            with pytest.raises(
                click.UsageError,
                match='Image "ggshield-non-existant:latest" not found',
            ):
                docker_save_to_tmp(
                    "ggshield-non-existant", self.TMP_ARCHIVE, DOCKER_TIMEOUT
                )

    def test_docker_save_image_need_pull(self):
        """
        GIVEN a Docker image we do not have locally
        WHEN we try to save it
        THEN we first pull it and then save it

        This test expects the following calls to `docker` commands:

        - docker save <image_name> -o <something>
          -> Fake failure
        - docker pull <image_name>
          -> Fake success
        - docker save <image_name> -o <something>
          -> Fake success
        """
        with patch(
            "subprocess.run",
            side_effect=[
                subprocess.CalledProcessError(
                    1, cmd=[], stderr=b"reference does not exist"
                ),
                None,
                None,
            ],
        ):
            docker_save_to_tmp(
                "ggshield-non-existant", self.TMP_ARCHIVE, DOCKER_TIMEOUT
            )

    def test_docker_save_image_fails(self):
        with patch(
            "subprocess.run",
            side_effect=subprocess.CalledProcessError(
                1, cmd=[], stderr=b"docker failed weirdly"
            ),
        ):
            with pytest.raises(
                UnexpectedError,
                match="Unable to save docker archive:",
            ):
                docker_save_to_tmp(
                    "ggshield-non-existant", self.TMP_ARCHIVE, DOCKER_TIMEOUT
                )

    def test_docker_save_image_timeout(self):
        with patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=[], timeout=DOCKER_TIMEOUT),
        ):
            expected_msg = f'Command "docker save ggshield-non-existant:latest -o {str(self.TMP_ARCHIVE)}" timed out'  # noqa: E501
            with pytest.raises(
                UnexpectedError,
                match=re.escape(expected_msg),
            ):
                docker_save_to_tmp(
                    "ggshield-non-existant", self.TMP_ARCHIVE, DOCKER_TIMEOUT
                )


def add_tar_member(tar: tarfile.TarFile, name: str, content: bytes) -> None:
    tar_info = tarfile.TarInfo(name)
    tar_info.size = len(content)
    tar.addfile(tar_info, io.BytesIO(content))


@pytest.mark.parametrize("layer_mode", ["w", "w:gz"])
def test_docker_archive_skips_executables(tmp_path: Path, layer_mode: str):
    """
    GIVEN a Docker archive with a layer containing executables without a binary
    extension and text files
    WHEN listing the scannables of the layer
    THEN only the text files are returned
    AND their content can be read
    """
    elf_content = b"\x7fELF\x02\x01\x01" + bytes(57)
    text_files = {
        "/app/run": "#!/bin/sh\necho hello\n",
        "/app/app.conf": "password = 1\n",
    }

    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode=layer_mode) as tar:
        add_tar_member(tar, "app/python3.12", elf_content)
        add_tar_member(tar, "app/run", text_files["/app/run"].encode())
        add_tar_member(tar, "app/lib/libfoo.so.1", elf_content)
        add_tar_member(tar, "app/app.conf", text_files["/app/app.conf"].encode())

    manifest = [{"Config": "config.json", "Layers": ["layer/layer.tar"]}]
    config = {
        "history": [{"created_by": "COPY . /"}],
        "rootfs": {"diff_ids": ["sha256:1234"]},
    }
    image_path = tmp_path / "image.tar"
    with tarfile.open(image_path, mode="w") as tar:
        add_tar_member(tar, "manifest.json", json.dumps(manifest).encode())
        add_tar_member(tar, "config.json", json.dumps(config).encode())
        add_tar_member(tar, "layer/layer.tar", layer.getvalue())

    with DockerImage.open(image_path) as image:
        (layer_info,) = image.layer_infos
        scannables = list(image.get_layer_scannables(layer_info, set()))

        assert {x.path.as_posix(): x.content for x in scannables} == text_files
