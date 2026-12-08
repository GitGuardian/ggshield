import re
import tarfile
from io import BytesIO
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Set, Union

import pytest

from ggshield.core.filter import init_exclusion_regexes
from ggshield.core.tar_utils import get_empty_tar
from ggshield.utils.files import (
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


def make_macho_content(magic: bytes) -> bytes:
    """Returns the header of a thin Mach-O executable (file type: MH_EXECUTE)"""
    byteorder = "big" if magic.startswith(b"\xfe") else "little"
    cpu_type = (0x0100000C).to_bytes(4, byteorder)
    cpu_subtype = bytes(4)
    filetype = (2).to_bytes(4, byteorder)
    return magic + cpu_type + cpu_subtype + filetype + bytes(16)


def make_pe_content(pe_offset: int = 128, signature: bytes = b"PE\0\0") -> bytes:
    """Returns the start of a PE file: a DOS header pointing to the PE signature"""
    dos_header = b"MZ" + bytes(58) + pe_offset.to_bytes(4, "little")
    return dos_header + bytes(pe_offset - len(dos_header)) + signature + bytes(20)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        pytest.param(b"\x7fELF\x02\x01\x01" + bytes(57), True, id="elf64-le"),
        pytest.param(b"\x7fELF\x01\x02\x01" + bytes(57), True, id="elf32-be"),
        pytest.param(make_macho_content(b"\xcf\xfa\xed\xfe"), True, id="macho64"),
        pytest.param(make_macho_content(b"\xce\xfa\xed\xfe"), True, id="macho32"),
        pytest.param(make_macho_content(b"\xfe\xed\xfa\xce"), True, id="macho32-be"),
        pytest.param(make_macho_content(b"\xfe\xed\xfa\xcf"), True, id="macho64-be"),
        pytest.param(
            b"\xca\xfe\xba\xbe" + (2).to_bytes(4, "big") + bytes(40),
            True,
            id="macho-universal",
        ),
        pytest.param(b"\xca\xfe\xba\xbe\0\0\0\x41" + bytes(40), True, id="java-class"),
        pytest.param(b"\0asm\x01\0\0\0" + bytes(8), True, id="wasm"),
        pytest.param(make_pe_content(), True, id="pe"),
        pytest.param(make_pe_content(pe_offset=4096), True, id="pe-far-signature"),
        pytest.param(b"", False, id="empty"),
        pytest.param(b"\x7fE", False, id="shorter-than-magic"),
        pytest.param(b"#!/bin/sh\necho hello\n", False, id="script"),
        pytest.param(b"\x7fELF is a file format\n", False, id="text-starting-like-elf"),
        pytest.param(b"MZ is the signature of DOS executables\n", False, id="short-mz"),
        pytest.param(b"MZ" + b"a" * 200, False, id="mz-text"),
        pytest.param(make_pe_content(signature=b"NE\0\0"), False, id="mz-not-pe"),
        pytest.param(
            b"MZ" + bytes(58) + b"\xff\xff\xff\x7f", False, id="mz-bad-offset"
        ),
        pytest.param(
            b"\xcf\xfa\xed\xfe" + b" password = 1 # padding",
            False,
            id="macho-magic-gbk",
        ),
        pytest.param(
            "\ucafe\ubabe password = 1".encode("utf-16-be"),
            False,
            id="macho-universal-magic-utf-16-be",
        ),
        pytest.param(
            "\ufeed\uface password = 1".encode("utf-16-be"),
            False,
            id="macho-magic-utf-16-be",
        ),
        pytest.param(b"\xcf\xfa\xed\xfe" + bytes(4), False, id="macho-truncated"),
        pytest.param("password = 1".encode("utf-16"), False, id="utf-16"),
        pytest.param("password = 1".encode("utf-16-be"), False, id="utf-16-be"),
        pytest.param("password = 1".encode("utf-32"), False, id="utf-32"),
        pytest.param(b"Zero\0byte", False, id="text-with-zero-byte"),
    ],
)
def test_is_content_binary(content: bytes, expected: bool):
    """
    GIVEN the content of a file
    WHEN calling is_content_binary() on it
    THEN it returns True only for executables and libraries
    """
    assert is_content_binary(BytesIO(content)) is expected


def test_is_file_binary(tmp_path: Path):
    """
    GIVEN executables without a binary extension, a file with a binary extension and
    text files
    WHEN calling is_file_binary() on them
    THEN it returns True for all of them but the text files
    """
    elf_content = b"\x7fELF\x02\x01\x01" + bytes(57)

    executable = tmp_path / "python3.12"
    executable.write_bytes(elf_content)
    assert is_file_binary(executable)

    library = tmp_path / "libfoo.so.1"
    library.write_bytes(elf_content)
    assert is_file_binary(library)

    image = tmp_path / "image.png"
    image.write_text("not really an image")
    assert is_file_binary(image)

    script = tmp_path / "script"
    script.write_text("#!/bin/sh\necho hello\n")
    assert not is_file_binary(script)

    assert not is_file_binary(tmp_path / "does-not-exist")
