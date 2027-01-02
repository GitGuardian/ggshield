import logging
import os
import platform
import re
import subprocess
import sys
from enum import Enum
from functools import lru_cache
from itertools import takewhile
from pathlib import Path
from shutil import which
from typing import Dict, List, NamedTuple, Optional, Tuple, Union

from ggshield.utils.os import getenv_int


EMPTY_SHA = "0000000000000000000000000000000000000000"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

COMMAND_TIMEOUT = getenv_int("GG_GIT_TIMEOUT", 45)

logger = logging.getLogger(__name__)


class GitError(Exception):
    pass


class InvalidGitRefError(GitError):
    """
    Raised when the git reference does not exist
    """

    def __init__(self, ref: str):
        super().__init__(f"Not a git reference: {ref}.")


class NotAGitDirectory(GitError):
    def __init__(self):
        super().__init__("Not a git directory.")


class GitExecutableNotFound(GitError):
    pass


class GitCommandTimeoutExpired(GitError):
    pass


class GitTooOldError(GitError):
    def __init__(self, required: Tuple[int, int], found: str):
        super().__init__(
            f"This command needs git {required[0]}.{required[1]} or newer."
            f" Found git {found}."
        )


# Options that older git rejects, with the first git version that accepts them.
_OPTION_MIN_GIT_VERSIONS: Dict[str, Tuple[int, int]] = {
    "--end-of-options": (2, 24),
    "--recurse-submodules": (2, 11),
}

_GIT_VERSION_RE = re.compile(r"^git version ((\d+)\.(\d+)\S*)")


class _GitVersion(NamedTuple):
    major_minor: Tuple[int, int]
    # As git prints it, such as `2.45.1.windows.1`
    text: str


class Filemode(Enum):
    """
    Enum class for git filemode.
    """

    MODIFY = "modified file"
    DELETE = "deleted file"
    NEW = "new file"
    RENAME = "renamed file"
    FILE = "file"
    UNMERGED = "unmerged file"
    UNKNOWN = "unknown"


def is_git_available() -> bool:
    return git_unavailable_reason() is None


def git_unavailable_reason() -> Optional[str]:
    """Return why git cannot be used on this machine, without a trailing period, or
    None when it can.
    """
    try:
        _get_git_path()
    except GitExecutableNotFound as exc:
        return str(exc)
    return None


_MACOS_CLT_GIT = "/Library/Developer/CommandLineTools/usr/bin/git"


def _macos_developer_git_exists() -> bool:
    """Conservatively check whether a real git is installed behind the /usr/bin/git stub.

    xcode-select is safe to run, unlike the stub, but a failure to answer
    must not render a working git unusable. This means that in very unlikely edge cases
    a user will be prompted to install git, even if not using git-based ggshield commands.
    """
    if Path(_MACOS_CLT_GIT).exists():
        return True
    try:
        result = subprocess.run(
            ["/usr/bin/xcode-select", "-p"], capture_output=True, timeout=1
        )
    except (OSError, subprocess.TimeoutExpired):
        return True
    if result.returncode != 0:
        return False
    developer_dir = result.stdout.decode("utf-8", errors="ignore").strip()
    return bool(developer_dir) and Path(developer_dir, "usr", "bin", "git").exists()


def _is_macos_clt_stub(git_path: str) -> bool:
    """True if git_path is the xcrun stub and no Command Line Tools are behind it.

    Running such a stub opens a GUI prompt asking to install them.
    """
    if sys.platform != "darwin" or _macos_developer_git_exists():
        return False
    try:
        with open(git_path, "rb") as f:
            # try to detect whether libxcselect is linked by searching for the path string in the header
            return b"libxcselect" in f.read(256 * 1024)
    except OSError:
        return False


def _get_git_path() -> str:
    git_path = _look_up_git()
    if isinstance(git_path, GitExecutableNotFound):
        raise GitExecutableNotFound(str(git_path))
    return git_path


@lru_cache(None)
def _look_up_git() -> Union[str, GitExecutableNotFound]:
    """Return the git executable, or why it cannot be used.

    A failure is cached too, because on a machine with the macOS Command Line Tools
    stub every lookup reads the stub and runs `xcode-select`.
    """
    git_path = which("git")

    if git_path is not None and _is_macos_clt_stub(git_path):
        # The default git binary is a macOS stub prompting the user to install
        # Xcode Command Line Tools. Before raising an error, check for other git
        # binaries on the PATH.
        stub_dir = os.path.dirname(os.path.abspath(git_path))
        path = os.pathsep.join(
            entry
            for entry in os.environ.get("PATH", "").split(os.pathsep)
            if entry and os.path.abspath(entry) != stub_dir
        )
        git_path = which("git", path=path) if path else None
        if git_path is None:
            return GitExecutableNotFound(
                "git is the Xcode Command Line Tools stub and the tools are not "
                "installed"
            )

    if git_path is None:
        return GitExecutableNotFound("unable to find git executable in PATH/PATHEXT")

    # lower()ing these would provide additional coverage on case-
    # insensitive filesystems but detection is problematic
    git_path = os.path.abspath(git_path)
    cwd = os.getcwd()
    path_env = [
        os.path.abspath(p) for p in os.environ.get("PATH", "").split(os.pathsep)
    ]

    # git was found - ignore git in cwd if cwd not in PATH
    if cwd == os.path.dirname(git_path) and cwd not in path_env:
        return GitExecutableNotFound("rejecting git executable in CWD not in PATH")

    logger.debug("Found git at %s", git_path)
    return git_path


@lru_cache(None)
def _git_rev_parse_absolute(option: str, wd_absolute: Path) -> Optional[str]:
    """
    Helper function for `_git_rev_parse` to only cache on absolute paths.
    """
    try:
        return git(["rev-parse", option], cwd=wd_absolute, log_stderr=False)
    except subprocess.CalledProcessError:
        return None


def _git_rev_parse(option: str, wd: Path) -> Optional[str]:
    return _git_rev_parse_absolute(option=option, wd_absolute=wd.resolve())


def simplify_git_url(url: str) -> str:
    """
    Removes elements from the git remote url.
    - scheme
    - credentials
    - port
    - extension
    https://user:pass@mygitlab.corp.com:84/path/to/repo.git -> mygitlab.corp.com/toto/titi/tata
    """
    for pattern, replace in (
        (r"https?://", ""),  # Scheme
        (r".+@", ""),  # Credentials
        (r":\d*/", "/"),  # Port
        (r"\.git$", ""),  # Github/Gitlab/BitBucket extension (**.git)
        (r"/_git/", "/"),  # Azure Devops extension (**/_git/**)
        (":", "/"),  # Normalize ssh url to https format
    ):
        url = re.sub(pattern, replace, url)
    return url


def is_git_dir(wd: Union[str, Path]) -> bool:
    return _git_rev_parse("--git-dir", Path(wd)) is not None


def is_git_working_tree(wd: Union[str, Path]) -> bool:
    return _git_rev_parse("--show-toplevel", Path(wd)) is not None


def get_git_root(wd: Optional[Union[str, Path]] = None) -> Path:
    """
    Fetches the root of the git repo.
    This corresponds to the root directory in the case of a working tree,
    or the `.git/` directory in the case of a quarantine during pre-receive.

    :param wd: working directory, defaults to None
    :return: absolute path to the git root, as a string.
    """
    if wd is None:
        wd = Path.cwd()
    else:
        wd = Path(wd)
    check_git_dir(wd)
    top_level = _git_rev_parse(option="--show-toplevel", wd=wd)
    if top_level is not None:
        return Path(top_level)
    root = _git_rev_parse(option="--git-dir", wd=wd)
    if root is None:
        raise NotAGitDirectory()
    return Path(root).resolve()


def check_git_dir(wd: Optional[Union[str, Path]] = None) -> None:
    """Check if folder is git directory."""
    if wd is None:
        wd = Path.cwd()
    if not is_git_dir(wd):
        raise NotAGitDirectory()


def git(
    command: List[str],
    timeout: int = COMMAND_TIMEOUT,
    check: bool = True,
    cwd: Optional[Union[str, Path]] = None,
    log_stderr: bool = True,
    ignore_git_config: bool = True,
) -> str:
    """Calls git with the given arguments, returns stdout as a string"""
    env = os.environ.copy()
    # Ensure git messages are in English
    env["LANG"] = "C"
    # Ensure git behavior is not affected by the user git configuration, but give us a
    # way to set some configuration (useful for safe.directory)
    if ignore_git_config:
        env["GIT_CONFIG_GLOBAL"] = os.getenv("GG_GIT_CONFIG", "")
        env["GIT_CONFIG_SYSTEM"] = ""

    if cwd is None:
        cwd = Path.cwd()

    _check_git_version(command)
    try:
        logger.debug("command=%s timeout=%d", command, timeout)
        result = subprocess.run(
            (
                [
                    _get_git_path(),
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "safe.directory=*",
                ]
                + (
                    ["-c", "core.longpaths=true"]
                    if platform.system() == "Windows"
                    else []
                )
                + command
            ),
            check=check,
            capture_output=True,
            timeout=timeout,
            env=env,
            cwd=str(cwd),
        )
        if result.stderr and log_stderr:
            logger.warning(
                "command=%s, stderr=%s",
                command,
                result.stderr.decode("utf-8", errors="ignore"),
            )
        return result.stdout.decode("utf-8", errors="ignore").rstrip()
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="ignore")
        if log_stderr:
            logger.error("command=%s, stderr=%s", command, stderr)
        if "detected dubious ownership in repository" in stderr:
            raise GitError(
                "Git command failed because of a dubious ownership in repository.\n"
                "If you still want to run ggshield, make sure you mark "
                "the current repository as safe for git with:\n"
                "   git config --global --add safe.directory <YOUR_REPO>"
            )
        raise exc
    except subprocess.TimeoutExpired:
        raise GitCommandTimeoutExpired(
            'Command "{}" timed out'.format(" ".join(command))
        )


@lru_cache(None)
def _git_version() -> Optional[_GitVersion]:
    """Return the version of git, or None if `git --version` cannot be read."""
    try:
        output = git(["--version"])
    except (subprocess.CalledProcessError, GitCommandTimeoutExpired, OSError):
        return None
    match = _GIT_VERSION_RE.match(output)
    if match is None:
        return None
    return _GitVersion((int(match.group(2)), int(match.group(3))), match.group(1))


def _check_git_version(command: List[str]) -> None:
    # Paths after `--` are not options
    options = takewhile(lambda arg: arg != "--", command)
    required = max(
        (
            _OPTION_MIN_GIT_VERSIONS[arg]
            for arg in options
            if arg in _OPTION_MIN_GIT_VERSIONS
        ),
        default=None,
    )
    if required is None:
        return
    version = _git_version()
    if version is not None and version.major_minor < required:
        raise GitTooOldError(required, version.text)


def git_ls(wd: Optional[Union[str, Path]] = None) -> List[str]:
    cmd = ["ls-files", "--recurse-submodules"]
    return git(cmd, timeout=600, cwd=wd).split("\n")


def _get_submodules_paths(wd: Optional[Union[str, Path]] = None) -> List[str]:
    cmd = ["submodule", "status"]
    return [
        submodule.split()[1]
        for submodule in git(cmd, timeout=600, cwd=wd).splitlines()
        if submodule
    ]


def git_ls_unstaged(wd: Optional[Union[str, Path]] = None) -> List[str]:
    # git command to get list of unstaged files in repo
    cmd = ["ls-files", "--others", "--exclude-standard"]
    unstaged_files = git(cmd, timeout=600, cwd=wd).splitlines()

    # --recurse-submodules is not compatible with --others so we
    # need to iterate over submodules to get the list of unstaged files
    for submodule in _get_submodules_paths(wd=wd):
        unstaged_files.extend(
            str(Path(submodule) / unstaged_file)
            for unstaged_file in git_ls_unstaged(
                wd=wd / Path(submodule) if wd else Path(submodule)
            )
        )
    return unstaged_files


def is_valid_git_commit_ref(ref: str, wd: Optional[Union[str, Path]] = None) -> bool:
    """
    Check if a reference is valid and can be resolved to a commit
    """
    if not wd:
        wd = Path.cwd()

    ref += "^{commit}"
    cmd = ["cat-file", "-e", "--end-of-options", ref]

    try:
        git(cmd, cwd=wd)
    except subprocess.CalledProcessError:
        return False

    return True


def check_git_ref(ref: str, wd: Optional[Union[str, Path]] = None) -> None:
    """Check if folder is a git repository and ref is a git reference."""
    if wd is None:
        wd = Path.cwd()
    check_git_dir(wd)

    if not is_valid_git_commit_ref(ref=ref, wd=wd):
        raise InvalidGitRefError(ref)


def get_list_commit_SHA(
    commit_range: str, max_count: Optional[int] = None
) -> List[str]:
    """
    Retrieve the list of commit SHA from a range.
    :param commit_range: A range of commits (ORIGIN...HEAD)
    :param max_count: If set, limits the number of SHA returned to this amount. This
    returns the *end* of the list, so max_count=3 returns [HEAD~2, HEAD~1, HEAD].
    """

    options = [] if max_count is None else ["--max-count", str(max_count)]
    # The range may come from CI environment variables: pass it after
    # --end-of-options so a value starting with `-` cannot be read as an option.
    revisions = ["--end-of-options", *commit_range.split()]

    try:
        commit_list = _rev_list(options + revisions)
    except subprocess.CalledProcessError as e:
        if b"bad revision" in e.stderr and "~1.." in commit_range:
            # We got asked to list commits for A~1...B. If A~1 does not exist, but A
            # does, then return A and its descendants until B.
            a_ref, remaining = commit_range.split("~1", maxsplit=1)
            if not is_valid_git_commit_ref(f"{a_ref}~1") and is_valid_git_commit_ref(
                a_ref
            ):
                commit_range = a_ref + remaining
                return [a_ref] + get_list_commit_SHA(commit_range)
        return []

    return commit_list


def get_list_all_commit_SHA() -> List[str]:
    """
    Retrieve the list of SHA of all commits reachable from any ref, oldest first.
    """
    try:
        return _rev_list(["--all"])
    except subprocess.CalledProcessError:
        return []


def _rev_list(args: List[str]) -> List[str]:
    # The trailing "--" makes rev-list print "bad revision" instead of telling the
    # range is ambiguous
    commit_list = git(["rev-list", "--reverse", *args, "--"]).split("\n")

    if "" in commit_list:
        commit_list.remove("")
        # only happens when git rev-list doesn't error
        # but returns an empty range, example git rev-list HEAD...

    return commit_list


def get_repository_url_from_path(wd: Path) -> Optional[str]:
    """
    Returns one of the repository remote urls. Returns None if no remote are found,
    or the directory is not a repository or we don't have git so we can't know if the
    directory is a repository.

    If GITGUARDIAN_GIT_REMOTE_FALLBACK_URL environment variable is set, it will be used as a
    fallback value when no remote URL can be detected from the git repository.
    """
    try:
        if not is_git_available() or not is_git_dir(wd):
            return _get_repository_url_fallback()
        remotes_raw = git(["remote", "-v"], cwd=wd).splitlines()
    except (subprocess.CalledProcessError, OSError):
        return _get_repository_url_fallback()

    url: Optional[str] = None
    for line in remotes_raw:
        if match := re.search(r"^(.*)\t(.*) \(fetch\)$", line):
            name, url = match.groups()
            if name == "origin":
                break

    if url:
        return simplify_git_url(url)

    return _get_repository_url_fallback()


def _get_repository_url_fallback() -> Optional[str]:
    """
    Returns the repository URL from the GITGUARDIAN_GIT_REMOTE_FALLBACK_URL environment variable.
    Returns None if the environment variable is not set or empty.
    """
    url = os.getenv("GITGUARDIAN_GIT_REMOTE_FALLBACK_URL")
    if url:
        return simplify_git_url(url)
    return None


def get_filepaths_from_ref(
    ref: str, wd: Optional[Union[str, Path]] = None
) -> List[Path]:
    """
    Fetches a list of all file paths indexed at a given reference in a git repository.
    :param ref: git reference, like a commit SHA, a relative reference like HEAD~1, ...
    :param wd: string path to the git repository. Defaults to current directory
    """
    if not wd:
        wd = Path.cwd()

    check_git_ref(ref, wd)

    filepaths = git(
        ["ls-tree", "--name-only", "--full-name", "-r", "--end-of-options", ref],
        cwd=wd,
    ).splitlines()
    return [Path(path_str) for path_str in filepaths]


def get_staged_filepaths(wd: Optional[Union[str, Path]] = None) -> List[Path]:
    """
    Fetches a list of all file paths at the index in a git repository.
    :param wd: string path to the git repository. Defaults to current directory
    """
    if not wd:
        wd = Path.cwd()

    filepaths = git(["ls-files", "--full-name", "-c"], cwd=wd).splitlines()
    return [Path(path_str) for path_str in filepaths]


@lru_cache(None)
def read_git_file(ref: str, path: Path, wd: Optional[Union[str, Path]] = None) -> str:
    # Use as_posix to handle git and Windows
    return git(["show", "--end-of-options", f"{ref}:{path.as_posix()}"], cwd=wd)


def get_remotes(wd: Optional[Union[str, Path]] = None) -> List[str]:
    """List all configured git remotes."""
    if not wd:
        wd = Path.cwd()
    return git(["remote"], cwd=wd).splitlines()


def get_default_branch(wd: Optional[Union[str, Path]] = None) -> str:
    """
    Return the default branch of the repository.

    Try to get the default branch from a remote, either origin or the first remote,
    otherwise return the config init.defaultBranch, or `master` if it is not set.

    Raise GitError if the branch guessed without a remote does not exist: a commit
    range based on it would be empty, and nothing would be scanned.
    """
    if not wd:
        wd = Path.cwd()

    remotes = get_remotes(wd)
    remote = None
    if "origin" in remotes:
        remote = "origin"
    elif len(remotes) > 0:
        remote = remotes[0]

    default_branch = None
    if remote is not None:
        for line in git(
            ["remote", "show", "--end-of-options", remote], cwd=wd
        ).splitlines():
            line = line.strip()
            if line.startswith("HEAD branch: "):
                default_branch = remote + "/" + line[len("HEAD branch: ") :]
                break

    if default_branch is None:
        # init.defaultBranch is usually set in the user git config, so read it. When
        # it is not set, `git config` fails, and git names the first branch `master`.
        init_default_branch = git(
            ["config", "init.defaultBranch"],
            cwd=wd,
            check=False,
            ignore_git_config=False,
        ).strip()
        default_branch = init_default_branch or "master"
        if not is_valid_git_commit_ref(default_branch, wd=wd):
            raise GitError(
                f"Cannot determine the default branch: branch '{default_branch}' does"
                " not exist. Add a remote or set init.defaultBranch."
            )

    return default_branch


def is_gitignored(path: Path) -> Optional[bool]:
    """
    Returns True if the path is ignored by git, False if it is not,
        or None if git is not available or the directory is not a git repository.
    :param path: path to the file or directory to check
    """
    working_dir = Path.cwd()
    if not is_git_available() or not is_git_dir(working_dir):
        return None
    else:
        res = git(["check-ignore", "--", path.as_posix()], cwd=working_dir, check=False)
        return res == path.as_posix()


def gitignore(path: Path):
    """
    Tries to add a path to the gitignore file.
    :param path: path to the file or directory to add to .gitignore
    """
    working_dir = Path.cwd()

    if not is_git_available() or not is_git_dir(working_dir):
        return

    repo_root = _git_rev_parse(option="--show-toplevel", wd=working_dir)
    if repo_root is not None:
        gitignore_path = Path(repo_root) / ".gitignore"
        posix_path = path.as_posix()
        try:
            # Check if the entry already exists in .gitignore
            if gitignore_path.is_file():
                existing_content = gitignore_path.read_text(encoding="utf-8")
                for line in existing_content.splitlines():
                    if line.strip() == posix_path:
                        return
            with open(gitignore_path, "a") as f:
                f.write("\n# Added by ggshield\n")
                f.write(posix_path + "\n")
        except OSError:
            logger.debug(
                "Failed to add %s to .gitignore in %s",
                path,
                working_dir,
            )
