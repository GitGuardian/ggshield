import os
import re
import shutil
import socket
import sys
import tarfile
import tempfile
from io import BytesIO
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Set, Union

import pytest

from ggshield.core.filter import init_exclusion_regexes
from ggshield.core.tar_utils import get_empty_tar
from ggshield.utils.files import (
    ListFilesMode,
    is_path_excluded,
    list_files,
    url_for_path,
)
from tests.repository import Repository
from tests.unit.conftest import write_text


def test_get_empty_tar():
    # WHEN creating an empty tar
    empty_tar_bytes = get_empty_tar()
    tar_stream = BytesIO(empty_tar_bytes)

    # THEN the file is considered as a .tar
    assert tarfile.is_tarfile(tar_stream)

    # AND it contains no file
    with tarfile.open(fileobj=tar_stream, mode="w:gz") as tar:
        assert len(tar.getmembers()) == 0


@pytest.mark.parametrize(
    "path,regexes,excluded",
    [
        ("foo", {"foo"}, True),
        (Path("dir/foo"), {"foo"}, True),
    ],
)
def test_is_path_excluded(
    path: Union[str, Path], regexes: Set[str], excluded: bool
) -> None:
    regexes = {re.compile(x) for x in regexes}
    assert is_path_excluded(path, regexes) == excluded


def test_is_path_excluded_tests_the_path_relative_to_the_root(tmp_path: Path) -> None:
    """
    GIVEN a project stored under a directory named `tmp`
    AND a `tmp/**` exclusion pattern
    WHEN checking whether paths are excluded relative to the project root
    THEN files of the project are not excluded because of the directory above it
    AND files of the project's own `tmp` directory are
    """
    root = tmp_path / "tmp" / "proj"
    (root / "tmp").mkdir(parents=True)
    (root / "config.env").write_text("")
    (root / "tmp" / "scratch.env").write_text("")
    regexes = init_exclusion_regexes(["tmp/**"])

    assert not is_path_excluded(root / "config.env", regexes, root=root)
    assert not is_path_excluded(root, regexes, root=root)
    assert is_path_excluded(root / "tmp" / "scratch.env", regexes, root=root)
    assert is_path_excluded(root / "tmp", regexes, root=root)
    # Without a root, the absolute path matches on the `tmp` directory above
    assert is_path_excluded(root / "config.env", regexes)


def test_list_files_git_repo(tmp_path: Path):
    """
    GIVEN a git repo
    WHEN calling get_filepaths
    THEN it should return all the commited and staged files
    and ignore files in .gitignore

    IF ignore_git_staged is set to True
    THEN it should return only the commited files
    and ignore files in .gitignore

    IF include_git_unstaged is set to True
    THEN it should return all the commited, staged and unstaged files
    and ignore files in .gitignore
    """
    local_repo = Repository.create(tmp_path)

    ignored_file = local_repo.path / "ignored_file"
    ignored_file.write_text("ignored")
    committed_file = local_repo.path / "committed_file"
    committed_file.write_text("committed")
    staged_file = local_repo.path / "staged_file"
    staged_file.write_text("staged")
    unstaged_file = local_repo.path / "unstaged_file"
    unstaged_file.write_text("unstaged")

    gitignore = local_repo.path / ".gitignore"
    gitignore.write_text("ignored_file")

    local_repo.add(committed_file, gitignore)
    local_repo.create_commit("initial commit")

    local_repo.add(staged_file)

    assert set(
        list_files(
            paths=[local_repo.path],
            exclusion_regexes={},
            list_files_mode=ListFilesMode.GIT_COMMITTED_OR_STAGED,
        )
    ) == {committed_file, staged_file, gitignore}

    assert set(
        list_files(
            paths=[local_repo.path],
            exclusion_regexes={},
            list_files_mode=ListFilesMode.GIT_COMMITTED,
        )
    ) == {committed_file, gitignore}

    assert set(
        list_files(
            paths=[local_repo.path],
            exclusion_regexes={},
            list_files_mode=ListFilesMode.ALL_BUT_GITIGNORED,
        )
    ) == {committed_file, staged_file, unstaged_file, gitignore}


@pytest.mark.parametrize(
    ("file_path", "expected"),
    [("front/file1.png", True), ("ignore/file2.png", False), ("file3.png", True)],
)
def test_get_ignored_files(tmp_path, file_path, expected):
    """
    GIVEN a directory
    WHEN listing its content
    THEN subdirectories matching the exclusion regexes are not inspected
    """
    file_path = tmp_path / file_path
    write_text(filename=str(file_path), content="")

    file_paths = list_files(
        paths=[tmp_path],
        exclusion_regexes={re.compile("ignore/.*")},
        list_files_mode=ListFilesMode.GIT_COMMITTED_OR_STAGED,
    )

    expected_paths = {file_path} if expected else set()
    assert file_paths == expected_paths


@pytest.mark.parametrize(
    "path,expected_url",
    [
        (PurePosixPath("/simple/path"), "file:///simple/path"),
        (PureWindowsPath(r"c:\Windows"), "file:///c:/Windows"),
        (PurePosixPath("relative/path"), "relative/path"),
        (PureWindowsPath(r"relative\win\path"), "relative/win/path"),
        (PurePosixPath("/path/with spaces"), "file:///path/with%20spaces"),
        (PurePosixPath("/étoile"), "file:///%C3%A9toile"),
    ],
)
def test_url_for_path(path: PurePath, expected_url: str):
    url = url_for_path(path)
    assert url == expected_url


def test_get_gitignored_files(tmp_path):
    """
    GIVEN a file, that is in the .gitignore
    WHEN listing its content
    THEN an empty set is returned
    """
    Repository.create(tmp_path)
    file_full_path = tmp_path / "file.txt"
    write_text(filename=str(tmp_path / ".gitignore"), content="file.txt")
    write_text(filename=str(file_full_path), content="")

    file_paths = list_files(
        paths=[file_full_path],
        exclusion_regexes=set(),
        list_files_mode=ListFilesMode.ALL_BUT_GITIGNORED,
    )

    assert file_paths == set()


def test_list_files_tests_patterns_relative_to_root(tmp_path: Path) -> None:
    """
    GIVEN a project stored under a directory named `tmp`, as an extracted archive
    is on Linux
    AND a `tmp/**` exclusion pattern
    WHEN listing the files of the project with the project as root
    THEN only the files of the project's own `tmp` directory are excluded
    """
    project = tmp_path / "tmp" / "proj"
    src_file = project / "src" / "a.py"
    tmp_file = project / "tmp" / "b.py"
    for path in (src_file, tmp_file):
        path.parent.mkdir(parents=True)
        path.write_text("")
    regexes = init_exclusion_regexes(["tmp/**"])

    assert list_files(
        paths=[project],
        exclusion_regexes=regexes,
        list_files_mode=ListFilesMode.ALL,
        root=project,
    ) == {src_file}


@pytest.mark.skipif(sys.platform == "win32", reason="Unix sockets and FIFOs")
@pytest.mark.enable_socket
def test_list_files_skips_non_regular_files() -> None:
    """
    GIVEN a directory holding a regular file, a Unix socket and a FIFO
    WHEN listing its files
    THEN only the regular file is returned
    """
    # tmp_path can exceed the ~107-byte limit of a Unix socket path
    directory = Path(tempfile.mkdtemp(dir="/tmp"))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        regular_file = directory / "a.txt"
        regular_file.write_text("")
        sock.bind(str(directory / "s.ipc"))
        os.mkfifo(directory / "fifo")

        assert list_files(
            paths=[directory],
            exclusion_regexes=set(),
            list_files_mode=ListFilesMode.ALL,
        ) == {regular_file}
    finally:
        sock.close()
        shutil.rmtree(directory)


def test_list_files_skips_tracked_files_deleted_from_working_tree(tmp_path: Path):
    """
    GIVEN a git repo with a committed file deleted from the working tree, unstaged
    WHEN listing its files in ALL_BUT_GITIGNORED mode
    THEN the deleted file is not returned
    """
    repo = Repository.create(tmp_path)
    kept_file = repo.path / "kept"
    kept_file.write_text("kept")
    deleted_file = repo.path / "deleted"
    deleted_file.write_text("deleted")
    repo.add(kept_file, deleted_file)
    repo.create_commit()
    deleted_file.unlink()

    assert list_files(
        paths=[repo.path],
        exclusion_regexes=set(),
        list_files_mode=ListFilesMode.ALL_BUT_GITIGNORED,
    ) == {kept_file}
