from enum import Enum, auto
from pathlib import Path, PurePath, PurePosixPath
from typing import List, Pattern, Set, Tuple, Union
from urllib.parse import quote

from ggshield.utils._binary_extensions import BINARY_EXTENSIONS
from ggshield.utils.git_shell import (
    get_filepaths_from_ref,
    git_ls,
    git_ls_unstaged,
    is_git_dir,
)


class InvalidPathError(Exception):
    """Raised when a path argument is invalid (does not exist, etc.)."""

    pass


def expand_path_args(raw_paths: Tuple[str, ...]) -> List[Path]:
    """Expand ``@file`` arguments into real paths.

    Each element of *raw_paths* is either a literal path or a ``@file``
    reference.  When a ``@file`` reference is encountered the referenced file
    is read and each non-blank line is treated as a path.  All resulting paths
    are resolved and validated for existence.

    Raises :class:`InvalidPathError` if any path is invalid.
    """
    expanded: List[Path] = []
    for raw in raw_paths:
        if raw.startswith("@"):
            list_file = Path(raw[1:])
            if not list_file.is_file():
                raise InvalidPathError(
                    f"Path list file '{list_file}' does not exist or is not a file."
                )
            for line_no, line in enumerate(list_file.read_text().splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                p = Path(line).resolve()
                if not p.exists():
                    raise InvalidPathError(
                        f"In '{list_file}', line {line_no}: "
                        f"path '{line}' does not exist."
                    )
                expanded.append(p)
        else:
            p = Path(raw).resolve()
            if not p.exists():
                raise InvalidPathError(f"Path '{raw}' does not exist.")
            expanded.append(p)
    if not expanded:
        raise InvalidPathError("No paths provided.")
    return expanded


class ListFilesMode(Enum):
    """
    Control `get_filepaths()` behavior:

    - ALL: list all specified paths. If one of the path is a directory, list all its paths recursively.
    - ALL_BUT_GITIGNORED: like ALL, except those ignored by git (listed in .gitignore).
    - GIT_COMMITTED_OR_STAGED: list all committed files and all staged files.
    - GIT_COMMITTED: list only committed files.
    """

    GIT_COMMITTED = auto()
    GIT_COMMITTED_OR_STAGED = auto()
    ALL_BUT_GITIGNORED = auto()
    ALL = auto()


def is_path_excluded(
    path: Union[str, Path], exclusion_regexes: Set[Pattern[str]]
) -> bool:
    path = Path(path)
    if path.is_dir():
        # The directory exclusion regexes have to end with a slash
        # To check if path is excluded, we need to add a trailing slash
        path_string = f"{PurePosixPath(path)}/"
    else:
        path_string = str(PurePosixPath(path))
    return any(r.search(path_string) for r in exclusion_regexes)


def list_files(
    paths: List[Path],
    exclusion_regexes: Set[Pattern[str]],
    list_files_mode: ListFilesMode,
) -> Set[Path]:
    """
    Retrieve a set of the files inside `paths`.

    Note: only plain files are returned, not directories.
    """
    targets: Set[Path] = set()
    for path in paths:
        if path.is_file():
            if (
                list_files_mode == ListFilesMode.ALL_BUT_GITIGNORED
                and is_git_dir(path.parent)
                and path.name not in git_ls_unstaged(path.parent) + git_ls(path.parent)
            ):
                continue
            targets.add(path)
        elif path.is_dir():
            _targets = set()
            if list_files_mode != ListFilesMode.ALL and is_git_dir(path):
                target_filepaths = (
                    get_filepaths_from_ref("HEAD", wd=path)
                    if list_files_mode == ListFilesMode.GIT_COMMITTED
                    else git_ls(path)
                )
                _targets = {path / x for x in target_filepaths}
                if list_files_mode == ListFilesMode.ALL_BUT_GITIGNORED:
                    _targets.update({path / x for x in git_ls_unstaged(path)})
            else:
                _targets = path.rglob(r"*")

            for file_path in _targets:
                if not file_path.is_dir() and not is_path_excluded(
                    file_path, exclusion_regexes
                ):
                    targets.add(file_path)
    return targets


def is_path_binary(path: Union[str, Path]) -> bool:
    ext = Path(path).suffix
    # `[1:]` because `ext` starts with a "." but extensions in `BINARY_EXTENSIONS` do not
    return ext[1:] in BINARY_EXTENSIONS


# Number of bytes of a file `is_content_binary()` needs to see. It must be large enough
# to include the PE header, whose offset is stored in the DOS header (usually below 512).
BINARY_HEAD_SIZE = 1024

# Magic numbers of executable and object formats. All of them start with bytes which
# are not valid at the start of a UTF-8, UTF-16 or UTF-32 text, so text cannot match.
_BINARY_MAGIC_NUMBERS = (
    b"\x7fELF",  # ELF (Linux, BSD...)
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit, big-endian
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit, big-endian
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit, little-endian
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit, little-endian
    b"\xca\xfe\xba\xbe",  # Mach-O universal binary (also Java class files)
    b"\xbe\xba\xfe\xca",  # Mach-O universal binary, little-endian
    b"\x00asm",  # WebAssembly
)


def is_content_binary(head: bytes) -> bool:
    """
    Return True if `head`, the first `BINARY_HEAD_SIZE` bytes of a file, shows that the
    file is an executable or object file.

    This catches the binaries `is_path_binary()` misses because their name has no
    telling suffix (`python3.12`, `libfoo.so.1`, a program without extension...).

    It does not try to guess whether arbitrary content is binary: text in UTF-16 or
    UTF-32, or with a few NUL bytes, is scanned today and must stay so.
    """
    if head.startswith(_BINARY_MAGIC_NUMBERS):
        return True

    # PE (Windows executables and DLLs): the "MZ" DOS header stores the offset of the
    # "PE\0\0" signature at 0x3c. Checking the signature avoids mistaking a text file
    # starting with "MZ" for an executable.
    if head.startswith(b"MZ") and len(head) >= 0x40:
        pe_offset = int.from_bytes(head[0x3C:0x40], "little")
        return head[pe_offset : pe_offset + 4] == b"PE\0\0"

    return False


def is_file_binary(path: Path) -> bool:
    """
    Return True if `path` is a file known to be binary, either from its suffix or from
    the beginning of its content. Only the beginning of the file is read.
    """
    if is_path_binary(path):
        return True
    try:
        # Check is_file() first: opening a FIFO would block
        if not path.is_file():
            return False
        with path.open("rb") as fp:
            return is_content_binary(fp.read(BINARY_HEAD_SIZE))
    except OSError:
        # Let the code which reads the file report the problem
        return False


def url_for_path(path: PurePath) -> str:
    if not path.is_absolute():
        return quote(path.as_posix())

    # Allow ':'. This is required to represent the Windows drive in an URL.
    path_str = quote(path.as_posix(), safe="/:")
    if path_str[0] == "/":
        return f"file://{path_str}"
    else:
        # This happens for Windows paths: `path_str` is something like "c:/foo/bar"
        return f"file:///{path_str}"
