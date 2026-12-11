import os
from enum import Enum, auto
from pathlib import Path, PurePath, PurePosixPath
from typing import BinaryIO, List, Optional, Pattern, Set, Tuple, Union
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


def project_relative_path(path: Union[str, Path], root: Union[str, Path]) -> Path:
    """
    `path` relative to the project root `root`, with symlinks resolved.

    A path outside `root` has no project-relative form: it is returned resolved.
    If resolution fails, `path` is returned unchanged.
    """
    try:
        resolved = Path(os.path.realpath(path))
        real_root = Path(os.path.realpath(root))
    except (OSError, ValueError):
        return Path(path)
    try:
        return resolved.relative_to(real_root)
    except ValueError:
        return resolved


def is_path_excluded(
    path: Union[str, Path],
    exclusion_regexes: Set[Pattern[str]],
    root: Optional[Union[str, Path]] = None,
) -> bool:
    """
    Whether one of `exclusion_regexes` matches `path`.

    Exclusion patterns are relative to the project. When `root`, the project root,
    is given, `path` is tested relative to it: tested as an absolute path, a
    pattern would also match a directory above the project, so `tmp/**` would
    exclude every file of a project stored under `/tmp`.
    """
    path = Path(path)
    tested = path if root is None else project_relative_path(path, root)
    if root is not None and tested == Path("."):
        # The project root itself: a project-relative pattern cannot name it
        return False
    if path.is_dir():
        # The directory exclusion regexes have to end with a slash
        # To check if path is excluded, we need to add a trailing slash
        path_string = f"{PurePosixPath(tested)}/"
    else:
        path_string = str(PurePosixPath(tested))
    return any(r.search(path_string) for r in exclusion_regexes)


def list_files(
    paths: List[Path],
    exclusion_regexes: Set[Pattern[str]],
    list_files_mode: ListFilesMode,
    root: Optional[Path] = None,
) -> Set[Path]:
    """
    Retrieve a set of the files inside `paths`.

    When `root` is given, files are tested against `exclusion_regexes` relative to
    it, as in `is_path_excluded()`.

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
                    file_path, exclusion_regexes, root=root
                ):
                    targets.add(file_path)
    return targets


def is_path_binary(path: Union[str, Path]) -> bool:
    ext = Path(path).suffix
    # `[1:]` because `ext` starts with a "." but extensions in `BINARY_EXTENSIONS` do not
    return ext[1:] in BINARY_EXTENSIONS


# Magic numbers of thin Mach-O executables and libraries, 32 and 64-bit, grouped by
# the byte order of the rest of their header
_MACH_O_BIG_ENDIAN_MAGICS = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf")
_MACH_O_LITTLE_ENDIAN_MAGICS = (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")

# Highest file type of a Mach-O header (MH_FILESET)
_MACH_O_MAX_FILETYPE = 12

# Magic numbers of universal ("fat") Mach-O binaries, 32 and 64-bit. Java class files
# also start with the first one.
_MACH_O_UNIVERSAL_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")

# Size of the DOS header at the start of a PE file. Its last 4 bytes are the offset of
# the PE signature.
_DOS_HEADER_SIZE = 64


def is_content_binary(fp: BinaryIO) -> bool:
    """
    Return True if the content of `fp` starts like an executable or a library: ELF,
    Mach-O, PE or WebAssembly.

    `fp` must be seekable. Its position is not restored.

    This looks at file signatures instead of looking for non-text bytes, because
    ggshield scans UTF-16 and UTF-32 files, which are full of zero bytes.
    """
    fp.seek(0)
    header = fp.read(_DOS_HEADER_SIZE)

    # ELF: magic, then class (32 or 64-bit), data encoding (little or big-endian) and
    # version (always 1)
    if (
        header[:4] == b"\x7fELF"
        and header[4:5] in (b"\x01", b"\x02")
        and header[5:6] in (b"\x01", b"\x02")
        and header[6:7] == b"\x01"
    ):
        return True

    # Mach-O: the magic alone is not enough, some text files start with the same bytes
    # in encodings such as GBK or UTF-16 without BOM. Also check the file type, the
    # fourth 32-bit field of the header.
    if header[:4] in _MACH_O_BIG_ENDIAN_MAGICS and len(header) >= 16:
        return 1 <= int.from_bytes(header[12:16], "big") <= _MACH_O_MAX_FILETYPE
    if header[:4] in _MACH_O_LITTLE_ENDIAN_MAGICS and len(header) >= 16:
        return 1 <= int.from_bytes(header[12:16], "little") <= _MACH_O_MAX_FILETYPE

    # Universal Mach-O: the magic is followed by the number of architectures, as a
    # big-endian 32-bit integer. For a Java class file these 4 bytes are the version of
    # the format, which is small enough to match too: this is fine, it is a binary.
    if header[:4] in _MACH_O_UNIVERSAL_MAGICS and len(header) >= 8:
        return 1 <= int.from_bytes(header[4:8], "big") <= 0xFFFF

    # WebAssembly: magic, then version 1
    if header[:8] == b"\0asm\x01\0\0\0":
        return True

    # PE: "MZ" is too short to be trusted on its own, a text file can start with these
    # letters. Check the PE signature the DOS header points to.
    if header[:2] == b"MZ" and len(header) == _DOS_HEADER_SIZE:
        fp.seek(int.from_bytes(header[-4:], "little"))
        return fp.read(4) == b"PE\0\0"

    return False


def is_file_binary(path: Path) -> bool:
    """
    Return True if `path` is a binary file, according to its extension or, failing
    that, to its content.
    """
    if is_path_binary(path):
        return True
    # Only open regular files: opening a FIFO would block
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fp:
            return is_content_binary(fp)
    except OSError:
        # Not readable: let the scan report it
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
