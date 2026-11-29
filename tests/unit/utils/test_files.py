import re
import tarfile
from io import BytesIO
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Set, Union

import pytest

from ggshield.core.tar_utils import get_empty_tar
from ggshield.utils.files import (
    BINARY_HEAD_SIZE,
    ListFilesMode,
    is_content_binary,
    is_file_binary,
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


def make_pe_header(pe_offset: int = 0x80) -> bytes:
    """Return the beginning of a minimal PE file: a DOS header and a PE signature"""
    dos_header = b"MZ" + b"\0" * 0x3A + pe_offset.to_bytes(4, "little")
    return dos_header.ljust(pe_offset, b"\0") + b"PE\0\0" + b"\0" * 100


@pytest.mark.parametrize(
    ["head", "expected"],
    [
        pytest.param(b"\x7fELF\x02\x01\x01" + b"\0" * 100, True, id="elf"),
        pytest.param(b"\xcf\xfa\xed\xfe\x07\0\0\x01", True, id="macho-64-le"),
        pytest.param(b"\xce\xfa\xed\xfe\x07\0\0\x01", True, id="macho-32-le"),
        pytest.param(b"\xfe\xed\xfa\xcf\x01\0\0\x07", True, id="macho-64-be"),
        pytest.param(b"\xfe\xed\xfa\xce\x01\0\0\x07", True, id="macho-32-be"),
        pytest.param(b"\xca\xfe\xba\xbe\0\0\0\x02", True, id="macho-universal"),
        pytest.param(b"\x00asm\x01\0\0\0", True, id="wasm"),
        pytest.param(make_pe_header(), True, id="pe"),
        pytest.param(make_pe_header(pe_offset=0x200), True, id="pe-far-signature"),
        # Not binaries
        pytest.param(b"", False, id="empty"),
        pytest.param(b"#!/bin/sh\necho hello\n", False, id="shell-script"),
        pytest.param(b"ELF is a format", False, id="text-mentioning-elf"),
        pytest.param(
            b"MZ-1234: fix the thing\n" * 10, False, id="text-starting-with-mz"
        ),
        pytest.param(b"MZ", False, id="mz-only"),
        pytest.param(b"Zero\0byte", False, id="text-with-nul"),
        pytest.param("secret = 'x'".encode("utf-16-le"), False, id="utf-16-le"),
        pytest.param("secret = 'x'".encode("utf-16-be"), False, id="utf-16-be"),
        pytest.param("secret = 'x'".encode("utf-32-le"), False, id="utf-32-le"),
        pytest.param(
            b"\xff\xfe" + "secret".encode("utf-16-le"), False, id="utf-16-bom"
        ),
        pytest.param(
            make_pe_header(pe_offset=BINARY_HEAD_SIZE + 10)[:BINARY_HEAD_SIZE],
            False,
            id="pe-signature-out-of-head",
        ),
    ],
)
def test_is_content_binary(head: bytes, expected: bool):
    """
    GIVEN the beginning of a file
    WHEN is_content_binary() is called on it
    THEN it returns True only for executable and object files
    AND text files, including UTF-16 and UTF-32 ones, are not mistaken for binaries
    """
    assert is_content_binary(head) == expected


@pytest.mark.parametrize(
    ["filename", "content", "expected"],
    [
        # These have no known binary suffix, they can only be recognized from content
        ("python3.12", b"\x7fELF" + b"\0" * 100, True),
        ("libfoo.so.1", b"\x7fELF" + b"\0" * 100, True),
        ("some-program", b"\xcf\xfa\xed\xfe" + b"\0" * 100, True),
        ("tool", make_pe_header(), True),
        # Known binary suffix: recognized without looking at the content
        ("image.png", b"not really a png", True),
        # Text files
        ("script", b"#!/usr/bin/env python3\nprint('hello')\n", False),
        ("empty", b"", False),
        ("config.conf", "secret = 'x'".encode("utf-16"), False),
    ],
)
def test_is_file_binary(tmp_path: Path, filename: str, content: bytes, expected: bool):
    """
    GIVEN a file
    WHEN is_file_binary() is called on it
    THEN it detects binaries from their suffix or from the beginning of their content
    """
    path = tmp_path / filename
    path.write_bytes(content)
    assert is_file_binary(path) == expected


def test_is_file_binary_large_files(tmp_path: Path):
    """
    GIVEN a large text file and a large executable
    WHEN is_file_binary() is called on them
    THEN it tells them apart from the beginning of their content
    """
    path = tmp_path / "big"
    path.write_bytes(b"a" * (BINARY_HEAD_SIZE * 100))
    assert not is_file_binary(path)

    path.write_bytes(b"\x7fELF" + b"a" * (BINARY_HEAD_SIZE * 100))
    assert is_file_binary(path)


def test_is_file_binary_ignores_unreadable_paths(tmp_path: Path):
    """
    GIVEN a path which does not exist, and a directory
    WHEN is_file_binary() is called on them
    THEN it returns False and does not raise
    """
    assert not is_file_binary(tmp_path / "missing")
    assert not is_file_binary(tmp_path)
