import logging
import os
import platform
import subprocess
import tarfile
from io import BytesIO
from pathlib import Path
from typing import Optional
from unittest.mock import Mock, patch

import pytest

from ggshield.core.tar_utils import tar_from_ref_and_filepaths
from ggshield.utils import git_shell
from ggshield.utils.git_shell import (
    GitError,
    GitExecutableNotFound,
    GitTooOldError,
    InvalidGitRefError,
    NotAGitDirectory,
    _GitVersion,
    check_git_dir,
    check_git_ref,
    get_default_branch,
    get_filepaths_from_ref,
    get_list_all_commit_SHA,
    get_list_commit_SHA,
    get_remotes,
    get_repository_url_from_path,
    get_staged_filepaths,
    git,
    git_ls_unstaged,
    git_unavailable_reason,
    gitignore,
    is_git_available,
    is_git_dir,
    is_gitignored,
    is_valid_git_commit_ref,
    read_git_file,
    simplify_git_url,
)
from ggshield.utils.os import cd
from tests.repository import Repository


def _add_remote(
    repository: Repository, repository_name: str, remote_name: Optional[str] = "origin"
):
    remote_url = f"https://github.com/owner/{repository_name}.git"
    repository.git("remote", "add", remote_name, remote_url)


def _create_repository_with_remote(
    repository_path: Path,
    repository_name: str,
    remote_name: Optional[str] = "origin",
):
    local_repo = Repository.create(repository_path, bare=True)
    _add_remote(local_repo, repository_name, remote_name)
    return local_repo


def test_is_git_available(no_git):
    assert not is_git_available()


def test_git_lookup_caches_a_failure(monkeypatch):
    """
    GIVEN git cannot be found
    WHEN git availability is checked and git is called
    THEN git is looked up once and every caller gets the same reason
    """
    m_which = Mock(return_value=None)
    monkeypatch.setattr(git_shell, "which", m_which)
    reason = "unable to find git executable in PATH/PATHEXT"
    assert git_unavailable_reason() == reason
    assert not is_git_available()
    with pytest.raises(GitExecutableNotFound, match=reason):
        git(["--version"])
    assert m_which.call_count == 1


@pytest.mark.parametrize(
    ("gits_on_path", "expected"),
    (
        (["stub"], None),
        (["git"], 0),
        (["stub", "git"], 1),
        (["unreadable"], 0),
    ),
    ids=("stub only", "real git", "stub then real git", "unreadable git"),
)
def test_macos_clt_stub(monkeypatch, tmp_path, gits_on_path, expected):
    """
    GIVEN macOS with no Command Line Tools installed
    WHEN resolving the git executable
    THEN the xcrun stub is never returned, so it is never run and cannot open the
    install prompt, but any real git on PATH still is
    """
    monkeypatch.setattr(git_shell.sys, "platform", "darwin")
    monkeypatch.setattr(git_shell, "_macos_developer_git_exists", lambda: False)

    gits = []
    for index, kind in enumerate(gits_on_path):
        directory = tmp_path / str(index)
        directory.mkdir()
        git_path = directory / "git"
        git_path.write_bytes(b"\0" * 1000 + (b"libxcselect" if kind == "stub" else b""))
        git_path.chmod(0o111 if kind == "unreadable" else 0o755)
        gits.append(git_path)
    monkeypatch.setenv("PATH", os.pathsep.join(str(g.parent) for g in gits))

    if expected is None:
        assert not is_git_available()
    else:
        assert git_shell._get_git_path() == str(gits[expected])


@pytest.mark.parametrize(
    ("clt_git_installed", "xcode_select", "expected"),
    (
        (True, None, True),
        (False, (2, ""), False),
        (False, (0, "DEVELOPER_DIR"), True),
        (False, OSError("no xcode-select"), True),
    ),
    ids=(
        "command line tools installed",
        "no developer directory",
        "developer directory holding git",
        "xcode-select unusable",
    ),
)
def test_macos_developer_git_exists(
    monkeypatch, tmp_path, clt_git_installed, xcode_select, expected
):
    """
    GIVEN a macOS machine whose developer tools may or may not be installed
    WHEN checking whether a real git sits behind the /usr/bin/git stub
    THEN it answers yes unless it can prove otherwise, so a working git is never
    declared unusable
    """
    clt_git = tmp_path / "CommandLineTools" / "git"
    if clt_git_installed:
        clt_git.parent.mkdir()
        clt_git.touch()
    monkeypatch.setattr(git_shell, "_MACOS_CLT_GIT", str(clt_git))

    developer_dir = tmp_path / "developer"
    (developer_dir / "usr" / "bin").mkdir(parents=True)
    (developer_dir / "usr" / "bin" / "git").touch()

    def fake_run(*args, **kwargs):
        if isinstance(xcode_select, Exception):
            raise xcode_select
        returncode, stdout = xcode_select
        if stdout == "DEVELOPER_DIR":
            stdout = str(developer_dir)
        return subprocess.CompletedProcess(args, returncode, stdout.encode(), b"")

    monkeypatch.setattr(git_shell.subprocess, "run", fake_run)

    assert git_shell._macos_developer_git_exists() is expected


def test_git_shell():
    assert "usage: git" in git(["help"])


def test_is_git_dir(tmp_path):
    assert is_git_dir(os.getcwd())
    assert not is_git_dir(str(tmp_path))


def test_is_valid_git_commit_ref():
    assert is_valid_git_commit_ref("HEAD")
    assert not is_valid_git_commit_ref("invalid_ref")


def test_is_valid_git_commit_ref_passes_ref_after_end_of_options():
    """
    GIVEN a ref that looks like a git option
    WHEN is_valid_git_commit_ref() is called
    THEN the ref is passed after --end-of-options and is reported as invalid
    """
    with patch("ggshield.utils.git_shell.git", wraps=git) as git_spy:
        assert not is_valid_git_commit_ref("--batch")

    cmds = [c.args[0] for c in git_spy.call_args_list]
    assert ["cat-file", "-e", "--end-of-options", "--batch^{commit}"] in cmds


def test_read_git_file_does_not_interpret_ref_as_option(tmp_path):
    """
    GIVEN a ref that looks like a `git show` option writing to a file
    WHEN read_git_file() is called with it
    THEN git fails to resolve the ref and does not write the file
    """
    repo = Repository.create(tmp_path / "repo")
    (repo.path / "a.txt").write_text("content")
    repo.add("a.txt")
    repo.create_commit()
    injected = tmp_path / "injected"

    with pytest.raises(subprocess.CalledProcessError):
        read_git_file(f"--output={injected}", Path("a.txt"), repo.path)

    assert list(tmp_path.glob("injected*")) == []


def test_get_list_commit_SHA_does_not_interpret_range_as_option(tmp_path):
    """
    GIVEN a commit range that looks like a `git rev-list` option writing to a file
    WHEN get_list_commit_SHA() is called with it
    THEN the range is passed after --end-of-options, no commit is returned and the
    file is left untouched
    """
    repo = Repository.create(tmp_path / "repo")
    repo.create_commit()
    target = tmp_path / "target"
    target.write_text("keep me")

    with cd(str(repo.path)):
        assert get_list_commit_SHA(f"--output={target}") == []

    assert target.read_text() == "keep me"


def test_get_list_commit_SHA(tmp_path):
    """
    GIVEN a repository with 3 commits
    WHEN get_list_commit_SHA() is called with a range, a space-separated list of
    revisions, a max count, or a range starting before the root commit
    THEN it returns the expected commits, oldest first
    """
    repo = Repository.create(tmp_path / "repo")
    shas = [repo.create_commit() for _ in range(3)]

    with cd(str(repo.path)):
        assert get_list_commit_SHA(f"{shas[0]}...{shas[2]}") == shas[1:]
        assert get_list_commit_SHA(f"^{shas[0]} {shas[2]}") == shas[1:]
        assert get_list_commit_SHA("HEAD", max_count=2) == shas[1:]
        assert get_list_commit_SHA(f"{shas[0]}~1...{shas[2]}") == shas
        assert get_list_all_commit_SHA() == shas


def test_check_git_dir(tmp_path):
    """
    GIVEN a git checkout
    AND check_git_dir() has been called without arguments in it
    AND it did not raise an exception
    WHEN the current directory is changed to a directory which is not a git checkout
    AND check_git_dir() is called without arguments
    THEN it raises an exception

    (this tests the LRU cache on the functions in git_shell.py works correctly)
    """
    check_git_dir()

    with cd(str(tmp_path)):
        with pytest.raises(NotAGitDirectory):
            check_git_dir()


def test_check_git_ref_invalid_git_path(tmp_path):
    # WHEN checking a non git path
    with cd(str(tmp_path)):
        # THEN function throws an error
        with pytest.raises(NotAGitDirectory):
            check_git_ref(ref="HEAD")


def test_check_git_ref_valid_git_path(tmp_path):
    # GIVEN a remote repository
    remote_repo = Repository.create(tmp_path / "remote", bare=True)

    # AND a local clone
    local_repo_path = tmp_path / "local"
    local_repo = Repository.clone(remote_repo.path, local_repo_path)
    local_repo.create_commit()
    local_repo.push()

    # THEN valid git references do not throw
    check_git_ref("HEAD", local_repo_path)
    check_git_ref("@{upstream}", local_repo_path)

    # AND other strings throw
    with pytest.raises(InvalidGitRefError):
        check_git_ref("invalid_ref", local_repo_path)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://user:password@github.com:84/GitGuardian/ggshield.git",
            "github.com/GitGuardian/ggshield",
        ),
        (
            "https://github.com/GitGuardian/ggshield.git",
            "github.com/GitGuardian/ggshield",
        ),
        (
            "git@github.com:GitGuardian/ggshield.git",
            "github.com/GitGuardian/ggshield",
        ),
        (
            "https://github.com/Git.Guar-di_an/gg.sh-ie_ld.git",
            "github.com/Git.Guar-di_an/gg.sh-ie_ld",
        ),
        (
            "https://gitlab.instance.ovh/owner/project/repository.git",
            "gitlab.instance.ovh/owner/project/repository",
        ),
        (
            "https://username@dev.azure.com/username/project/_git/repository",
            "dev.azure.com/username/project/repository",
        ),
        (
            "https://username@bitbucket.org/owner/repository.git",
            "bitbucket.org/owner/repository",
        ),
    ],
    ids=[
        "Full Github https",
        "Github https",
        "Github ssh",
        "Github special characters",
        "Gitlab https",
        "Azure Devops https",
        "BitBucket https",
    ],
)
def test_simplify_git_url(url, expected):
    assert expected == simplify_git_url(url)


def test_get_repository_url_from_path(tmp_path: Path):
    # GIVEN a local repository with remote url
    local_repo = _create_repository_with_remote(tmp_path, "repository")

    # THEN the remote url is returned in the root clone directory
    assert "repository" in get_repository_url_from_path(local_repo.path)
    # AND in a subdirectory
    subdirectory_path = local_repo.path / "subdirectory"
    subdirectory_path.mkdir()
    assert "repository" in get_repository_url_from_path(subdirectory_path)


def test_get_repository_url_from_path_no_repo(tmp_path: Path):
    # GIVEN a local directory with no remote git directory
    local_directory_path = tmp_path / "local"
    local_directory_path.mkdir()
    # AND a local repository with no remote git directory
    local_repository_path = tmp_path / "repo"
    repo = Repository.create(local_repository_path)
    repo.create_commit()

    # THEN no url is returned
    assert get_repository_url_from_path(local_directory_path) is None
    assert get_repository_url_from_path(local_repository_path) is None


def test_get_repository_url_from_path_two_remotes(tmp_path: Path):
    # GIVEN a local repository with two remotes
    local_repo = _create_repository_with_remote(
        repository_path=tmp_path,
        repository_name="repository1",
        remote_name="other_remote",
    )
    _add_remote(
        repository=local_repo,
        repository_name="repository2",
        remote_name="origin",
    )

    # THEN only one remote is returned, with priority to origin
    assert "repository2" in get_repository_url_from_path(local_repo.path)
    # AND in a subdirectory
    subdirectory_path = local_repo.path / "subdirectory"
    subdirectory_path.mkdir()
    assert "repository2" in get_repository_url_from_path(subdirectory_path)


def test_get_repository_url_from_path_different_repo(tmp_path: Path):
    # GIVEN two repositories with one remote each
    local_repo1 = _create_repository_with_remote(
        repository_path=tmp_path / "local1",
        repository_name="repository1",
    )
    local_repo2 = _create_repository_with_remote(
        repository_path=tmp_path / "local2",
        repository_name="repository2",
    )

    # THEN scanning repo 2 from repo 1 yields repo 2's remote url
    with cd(str(local_repo1.path)):
        assert "repository2" in get_repository_url_from_path(local_repo2.path)


def test_get_repository_url_from_path_subrepo(tmp_path: Path):
    # GIVEN two repositories, each with its remote, with repo2 nested inside repo1
    local_repo1 = _create_repository_with_remote(
        repository_path=tmp_path,
        repository_name="repository1",
    )
    local_repo2 = _create_repository_with_remote(
        repository_path=local_repo1.path / "nested",
        repository_name="repository2",
    )

    # THEN scanning local repo 1 returns remote repo 1 url
    assert "repository1" in get_repository_url_from_path(local_repo1.path)
    # AND scanning local repo 2 returns remote repo 2 url
    assert "repository2" in get_repository_url_from_path(local_repo2.path)


@pytest.mark.parametrize(
    ("has_remote", "env_var_value", "expected_result"),
    [
        # Repository with remote - remote takes precedence
        (True, None, "github.com/owner/repository"),
        (True, "https://github.com/fallback/repo.git", "github.com/owner/repository"),
        (True, "", "github.com/owner/repository"),
        # Repository without remote - fallback to env var
        (
            False,
            "https://github.com/fallback/repository.git",
            "github.com/fallback/repository",
        ),
        (False, None, None),
        (False, "", None),
    ],
    ids=[
        "repo_with_remote_no_env_var",
        "repo_with_remote_with_env_var_remote_wins",
        "repo_with_remote_empty_env_var",
        "repo_without_remote_with_env_var",
        "repo_without_remote_no_env_var",
        "repo_without_remote_empty_env_var",
    ],
)
def test_get_repository_url_from_path_with_fallback(
    tmp_path: Path,
    has_remote: bool,
    env_var_value: Optional[str],
    expected_result: Optional[str],
):
    """
    Test repository URL detection with GITGUARDIAN_GIT_REMOTE_FALLBACK_URL environment variable.
    Covers all combinations of having/not having a remote and having/not having env var.
    """
    # GIVEN a repository
    if has_remote:
        local_repo = _create_repository_with_remote(tmp_path, "repository")
        repo_path = local_repo.path
    else:
        local_repository_path = tmp_path / "repo"
        repo = Repository.create(local_repository_path)
        repo.create_commit()
        repo_path = local_repository_path

    # WHEN getting the repository URL with or without env var
    env_dict = (
        {"GITGUARDIAN_GIT_REMOTE_FALLBACK_URL": env_var_value}
        if env_var_value is not None
        else {}
    )
    with patch.dict(os.environ, env_dict, clear=False):
        url = get_repository_url_from_path(repo_path)

    # THEN the expected URL is returned
    assert url == expected_result


@pytest.mark.parametrize(
    ("env_var_value", "expected_result"),
    [
        # Non-git directory - fallback to env var
        (
            "https://github.com/fallback/repository.git",
            "github.com/fallback/repository",
        ),
        (None, None),
        ("", None),
    ],
    ids=[
        "non_git_dir_with_env_var",
        "non_git_dir_no_env_var",
        "non_git_dir_empty_env_var",
    ],
)
def test_get_repository_url_from_path_non_git_dir_with_fallback(
    tmp_path: Path,
    env_var_value: Optional[str],
    expected_result: Optional[str],
):
    """
    Test repository URL detection in non-git directories with GITGUARDIAN_GIT_REMOTE_FALLBACK_URL.
    """
    # GIVEN a local directory with no git repository
    local_directory_path = tmp_path / "local"
    local_directory_path.mkdir()

    # WHEN getting the repository URL with or without env var
    env_dict = (
        {"GITGUARDIAN_GIT_REMOTE_FALLBACK_URL": env_var_value}
        if env_var_value is not None
        else {}
    )
    with patch.dict(os.environ, env_dict, clear=False):
        url = get_repository_url_from_path(local_directory_path)

    # THEN the expected URL is returned
    assert url == expected_result


@pytest.mark.parametrize(
    ("fallback_url", "expected_simplified"),
    [
        (
            "https://github.com/owner/repo.git",
            "github.com/owner/repo",
        ),
        (
            "https://user:password@github.com:84/owner/repo.git",
            "github.com/owner/repo",
        ),
        (
            "git@gitlab.com:owner/repo.git",
            "gitlab.com/owner/repo",
        ),
        (
            "https://dev.azure.com/owner/project/_git/repository",
            "dev.azure.com/owner/project/repository",
        ),
    ],
    ids=[
        "simple_https_url",
        "https_with_credentials_and_port",
        "ssh_url",
        "azure_devops_url",
    ],
)
def test_get_repository_url_from_path_env_var_simplifies_url(
    tmp_path: Path,
    fallback_url: str,
    expected_simplified: str,
):
    """
    Test that GITGUARDIAN_GIT_REMOTE_FALLBACK_URL URLs are properly simplified.
    """
    # GIVEN a repository without a remote
    local_repository_path = tmp_path / "repo"
    repo = Repository.create(local_repository_path)
    repo.create_commit()

    # WHEN getting the repository URL with a complex fallback URL
    with patch.dict(os.environ, {"GITGUARDIAN_GIT_REMOTE_FALLBACK_URL": fallback_url}):
        url = get_repository_url_from_path(local_repository_path)

    # THEN the URL is simplified
    assert url == expected_simplified


@pytest.mark.parametrize(
    ("exception_type", "env_var_value", "expected_result"),
    [
        # Git command fails with CalledProcessError - fallback to env var
        (
            subprocess.CalledProcessError,
            "https://github.com/fallback/repository.git",
            "github.com/fallback/repository",
        ),
        (subprocess.CalledProcessError, None, None),
        # Git command fails with OSError - fallback to env var
        (
            OSError,
            "https://github.com/fallback/repository.git",
            "github.com/fallback/repository",
        ),
        (OSError, None, None),
    ],
    ids=[
        "called_process_error_with_env_var",
        "called_process_error_no_env_var",
        "os_error_with_env_var",
        "os_error_no_env_var",
    ],
)
def test_get_repository_url_from_path_with_git_command_error(
    tmp_path: Path,
    exception_type: type,
    env_var_value: Optional[str],
    expected_result: Optional[str],
):
    """
    Test that GITGUARDIAN_GIT_REMOTE_FALLBACK_URL is used when git command fails with an exception.
    This covers the exception handling block in get_repository_url_from_path.
    """
    # GIVEN a repository with a remote
    local_repo = _create_repository_with_remote(tmp_path, "repository")

    # AND the git command will raise an exception
    with patch("ggshield.utils.git_shell.git") as git_mock:
        if exception_type == subprocess.CalledProcessError:
            git_mock.side_effect = subprocess.CalledProcessError(
                1, ["git", "remote", "-v"], stderr=b"error"
            )
        else:  # OSError
            git_mock.side_effect = OSError("Permission denied")

        # WHEN getting the repository URL with or without env var
        env_dict = (
            {"GITGUARDIAN_GIT_REMOTE_FALLBACK_URL": env_var_value}
            if env_var_value is not None
            else {}
        )
        with patch.dict(os.environ, env_dict, clear=False):
            url = get_repository_url_from_path(local_repo.path)

    # THEN the fallback URL is returned (or None if no env var)
    assert url == expected_result


def test_get_filepaths_from_ref(tmp_path):
    # GIVEN a repository
    repo = Repository.create(tmp_path)
    repo.create_commit()

    # AND a first commit
    first_file = repo.path / "first.py"
    first_content = "First file (included)"
    first_file.write_text(first_content)
    repo.add("first.py")
    repo.create_commit()

    # AND a second commit
    second_file = repo.path / "second.py"
    second_content = "Second file (not included)"
    second_file.write_text(second_content)
    repo.add("second.py")
    repo.create_commit()

    # WHEN scanning since the second commit
    filepaths = [str(path) for path in get_filepaths_from_ref("HEAD~1", tmp_path)]

    # THEN file from first commit is part of filepaths
    assert "first.py" in filepaths
    # AND file from second commit is not part of filepaths
    assert "second.py" not in filepaths


def test_get_filepaths_from_ref_passes_ref_after_end_of_options(tmp_path):
    """
    GIVEN a repository
    WHEN get_filepaths_from_ref() is called
    THEN `git ls-tree` receives the ref after --end-of-options
    """
    repo = Repository.create(tmp_path)
    repo.create_commit()

    with patch("ggshield.utils.git_shell.git", wraps=git) as git_spy:
        get_filepaths_from_ref("HEAD", tmp_path)

    ls_tree_cmd = git_spy.call_args.args[0]
    assert ls_tree_cmd[0] == "ls-tree"
    assert ls_tree_cmd[-2:] == ["--end-of-options", "HEAD"]


def test_get_staged_filepaths(tmp_path):
    # GIVEN a repository
    repo = Repository.create(tmp_path)
    repo.create_commit()

    # AND a first commit
    first_file = repo.path / "first.py"
    first_content = "First file (included)"
    first_file.write_text(first_content)
    repo.add("first.py")
    repo.create_commit()

    # AND staged content
    second_file = repo.path / "second.py"
    second_content = "Second file (included)"
    second_file.write_text(second_content)
    repo.add("second.py")

    # WHEN scanning for files, including staged
    filepaths = [str(path) for path in get_staged_filepaths(tmp_path)]

    # THEN file from first commit is part of filepaths
    assert "first.py" in filepaths
    # AND staged file is part of filepaths
    assert "second.py" in filepaths


def test_tar_from_ref_and_filepaths(tmp_path):
    # GIVEN a repository
    repo = Repository.create(tmp_path)
    repo.create_commit()

    first_file_name = "first.py"
    first_ignored_file_name = "first_ignored.py"
    second_file_name = "second.py"

    # AND a first commit
    first_file = repo.path / first_file_name
    first_content = "First file (included)"
    first_file.write_text(first_content)
    repo.add(first_file_name)

    first_ignored_file = repo.path / first_ignored_file_name
    first_ignored_content = "First file (filtered out)"
    first_ignored_file.write_text(first_ignored_content)
    repo.add(first_ignored_file_name)
    repo.create_commit()

    # AND a second commit
    second_file = repo.path / second_file_name
    second_content = "Second file (not included)"
    second_file.write_text(second_content)
    repo.add(second_file_name)
    repo.create_commit()

    # AND a list of filepaths
    filepaths = [first_file_name]

    # WHEN creating a tar
    tarbytes = tar_from_ref_and_filepaths(
        "HEAD~1", [Path(path_str) for path_str in filepaths], wd=tmp_path
    )

    tar_stream = BytesIO(tarbytes)
    with tarfile.open(fileobj=tar_stream, mode="r:gz") as tar:
        filenames = tar.getnames()
        # THEN only first file in in tar
        assert filenames == [first_file_name]


def test_get_remotes(tmp_path):
    # GIVEN a repository with two remotes
    repo = Repository.create(tmp_path)
    repo.git("remote", "add", "origin", "https://a_remote_repo")
    repo.git("remote", "add", "upstream", "https://another_remote_repo")

    # wHEN listing remotes
    remotes = get_remotes(repo.path)

    # THEN all the remotes are listed
    assert set(remotes) == {"origin", "upstream"}


def test_get_default_branch_with_remote(tmp_path):
    # GIVEN a repository with a remote
    remote_repository = Repository.create(tmp_path / "remote", initial_branch="foo")
    remote_repository.create_commit()
    local_repository = Repository.clone(remote_repository.path, tmp_path / "local")

    # WHEN getting the default branch
    default_branch = get_default_branch(local_repository.path)

    # THEN the default branch is the remote initial branch
    assert default_branch == "origin/foo"


def test_get_default_branch_passes_remote_after_end_of_options(tmp_path):
    """
    GIVEN a repository with a remote
    WHEN getting the default branch
    THEN `git remote show` receives the remote name after --end-of-options
    """
    remote_repository = Repository.create(tmp_path / "remote")
    remote_repository.create_commit()
    local_repository = Repository.clone(remote_repository.path, tmp_path / "local")

    with patch("ggshield.utils.git_shell.git", wraps=git) as git_spy:
        get_default_branch(local_repository.path)

    assert ["remote", "show", "--end-of-options", "origin"] in [
        call.args[0] for call in git_spy.call_args_list
    ]


def test_get_default_branch_without_remote(tmp_path):
    # GIVEN a repository without a remote
    local_repository = Repository.create(tmp_path / "remote", initial_branch="foo")
    local_repository.create_commit()
    local_repository.git("config", "--local", "init.defaultBranch", "foo")

    # WHEN getting the default branch
    default_branch = get_default_branch(local_repository.path)

    # THEN the default branch is the initial branch
    assert default_branch == "foo"


def test_get_default_branch_without_remote_from_user_git_config(tmp_path, monkeypatch):
    """
    GIVEN a repository without a remote
    AND a user git config which sets init.defaultBranch
    WHEN getting the default branch
    THEN it is the one of the user git config
    """
    local_repository = Repository.create(tmp_path / "repo", initial_branch="foo")
    local_repository.create_commit()
    user_git_config = tmp_path / "gitconfig"
    user_git_config.write_text("[init]\n\tdefaultBranch = foo\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(user_git_config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    default_branch = get_default_branch(local_repository.path)

    assert default_branch == "foo"


def test_get_default_branch_without_remote_nor_init_default_branch(
    tmp_path, monkeypatch
):
    """
    GIVEN a repository without a remote
    AND no git config setting init.defaultBranch
    WHEN getting the default branch
    THEN it is `master`, the name git gives to the first branch in this case
    """
    local_repository = Repository.create(tmp_path / "repo", initial_branch="master")
    local_repository.create_commit()
    user_git_config = tmp_path / "gitconfig"
    user_git_config.touch()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(user_git_config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    default_branch = get_default_branch(local_repository.path)

    assert default_branch == "master"


@pytest.mark.parametrize(
    ("user_config", "guessed_branch"),
    (("", "master"), ("[init]\n\tdefaultBranch = foo\n", "foo")),
)
def test_get_default_branch_without_remote_missing_branch(
    tmp_path, monkeypatch, user_config, guessed_branch
):
    """
    GIVEN a repository without a remote, whose only branch is `main`
    AND a user git config which leads to another default branch
    WHEN getting the default branch
    THEN it fails instead of returning a branch which does not exist
    """
    local_repository = Repository.create(tmp_path / "repo", initial_branch="main")
    local_repository.create_commit()
    user_git_config = tmp_path / "gitconfig"
    user_git_config.write_text(user_config)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(user_git_config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    with pytest.raises(GitError, match=f"branch '{guessed_branch}' does not exist"):
        get_default_branch(local_repository.path)


def test_git_ls_unstaged(tmp_path):
    # GIVEN a repository
    repo = Repository.create(tmp_path)
    repo.create_commit()

    # AND a submodule
    submodule = Repository.create(repo.path / "submodule")
    submodule.create_commit()

    repo.git("submodule", "add", submodule.path)

    # AND unstaged files
    repo_file = repo.path / "repo_file"
    submodule_file = repo.path / "submodule" / "submodule_file"
    repo_file.write_text("Content")
    submodule_file.write_text("Content")

    # WHEN listing unstaged files
    unstaged_files = git_ls_unstaged(wd=repo.path)

    # THEN unstaged files in repo and submodule are returned
    # as relative to repo.path
    expected_paths = {x.relative_to(repo.path) for x in (repo_file, submodule_file)}
    assert {Path(x) for x in unstaged_files} == expected_paths


@patch("subprocess.run", return_value=Mock(stdout=b""))
def test_git_command_includes_longpaths_on_windows(mock_run):
    # GIVEN any git command
    git(["status"])
    mock_run.assert_called_once()

    # THEN the command includes core.longpaths=true if on Windows
    command = mock_run.call_args[0][0]
    longpaths_included = any(param == "core.longpaths=true" for param in command)
    if platform.system() == "Windows":
        assert (
            longpaths_included
        ), f"core.longpaths=true not found in command: {command}"
    else:
        assert (
            not longpaths_included
        ), f"core.longpaths=true found in command: {command}"


def test_check_if_path_is_gitignored(tmp_path):
    # GIVEN a repository
    repo = Repository.create(tmp_path)
    repo.create_commit()

    # WHEN checking if the path is ignored
    with cd(str(repo.path)):
        not_ignored = is_gitignored(Path("*.pyc"))
        with open(repo.path / ".gitignore", "w") as f:
            f.write("*.pyc")
        ignored = is_gitignored(Path("*.pyc"))

    # THEN the correct value is returned
    assert ignored
    assert not_ignored is False


def test_check_if_path_is_gitignored_no_repo(tmp_path):
    # GIVEN a directory that is not a git repository
    # WHEN checking if the path is ignored
    with cd(str(tmp_path)):
        no_git = is_gitignored(Path("*.pyc"))

    # THEN None is returned
    assert no_git is None


def test_gitignore(tmp_path):
    # GIVEN a repository
    repo = Repository.create(tmp_path)
    repo.create_commit()

    # WHEN adding a path to the gitignore
    with cd(str(repo.path)):
        gitignore(Path("*.pyc"))

    # THEN the path is added to the gitignore file
    gitignore_content = (repo.path / ".gitignore").read_text()
    assert "\n*.pyc\n" in gitignore_content


def test_gitignore_with_existing_gitignore(tmp_path):
    # GIVEN a repository with an existing gitignore file
    repo = Repository.create(tmp_path)
    repo.create_commit()
    with open(tmp_path / ".gitignore", "w") as f:
        f.write("node_modules/")

    # WHEN adding a path to the gitignore
    with cd(str(repo.path)):
        gitignore(Path("*.pyc"))

    # THEN the path is added to the gitignore file
    gitignore_content = (repo.path / ".gitignore").read_text()
    assert "\n*.pyc\n" in gitignore_content


def test_gitignore_in_non_git_directory(tmp_path):
    # GIVEN a non-git directory
    # WHEN adding a path to the gitignore
    with cd(str(tmp_path)):
        gitignore(Path("*.pyc"))

    # THEN the path is not added to the gitignore file
    assert not (tmp_path / ".gitignore").exists()


def test_gitignore_write_error(caplog, tmp_path):
    # GIVEN a repository with a gitignore file that cannot be written
    repo = Repository.create(tmp_path)
    repo.create_commit()
    with open(tmp_path / ".gitignore", "w") as f:
        f.write("node_modules/")
    (tmp_path / ".gitignore").chmod(0o000)

    with caplog.at_level(logging.DEBUG):
        # WHEN adding a path to the gitignore
        with cd(str(repo.path)):
            gitignore(Path("*.pyc"))

        # THEN the error is logged
        assert "Failed to add *.pyc to .gitignore in" in caplog.text


@pytest.mark.parametrize(
    ("output", "expected"),
    (
        ("git version 1.8.3.1", _GitVersion((1, 8), "1.8.3.1")),
        ("git version 2.39.3 (Apple Git-146)", _GitVersion((2, 39), "2.39.3")),
        ("git version 2.45.1.windows.1", _GitVersion((2, 45), "2.45.1.windows.1")),
        ("not git", None),
    ),
)
def test_git_version_is_read_from_git(output, expected):
    """
    GIVEN `git --version` prints `output`
    WHEN the version of git is read
    THEN its major and minor numbers and its full version are returned, or None if
    the output is not a git version
    """
    with patch("ggshield.utils.git_shell.git", return_value=output):
        assert git_shell._git_version() == expected


@pytest.mark.parametrize(
    ("version", "command", "required"),
    (
        ((1, 8), ["rev-list", "--end-of-options", "HEAD"], "2.24"),
        ((2, 23), ["show", "--end-of-options", "HEAD"], "2.24"),
        ((2, 10), ["ls-files", "--recurse-submodules"], "2.11"),
    ),
)
def test_git_rejects_options_that_git_is_too_old_for(version, command, required):
    """
    GIVEN a git older than the first version that accepts an option
    WHEN git is called with that option
    THEN git does not run and the error names the version that the option needs
    """
    with patch(
        "ggshield.utils.git_shell._git_version",
        return_value=_GitVersion(version, "x.y.z"),
    ), patch("subprocess.run") as run:
        with pytest.raises(
            GitTooOldError,
            match=rf"^This command needs git {required} or newer\. Found git x\.y\.z\.$",
        ):
            git(command)
    run.assert_not_called()


@pytest.mark.parametrize(
    ("version", "command"),
    (
        ((1, 8), ["rev-parse", "--git-dir"]),
        ((2, 24), ["cat-file", "-e", "--end-of-options", "HEAD"]),
        ((2, 11), ["ls-files", "--recurse-submodules"]),
        (None, ["cat-file", "-e", "--end-of-options", "HEAD"]),
    ),
)
def test_git_runs_commands_that_git_supports(version, command):
    """
    GIVEN a git version, or a version that cannot be read
    WHEN git is called without the options this version rejects
    THEN the command runs
    """
    git_version = None if version is None else _GitVersion(version, "x.y.z")
    with patch("ggshield.utils.git_shell._git_version", return_value=git_version):
        git(command)


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["rev-parse", "--git-dir"], id="no_option"),
        pytest.param(["ls-files", "--", "--end-of-options"], id="path_after_separator"),
    ],
)
def test_git_reads_the_version_only_for_gated_options(command):
    """
    GIVEN a git command without any option that needs a recent git, or with a path
    named like one after `--`
    WHEN it runs
    THEN the version of git is not read
    """
    with patch("ggshield.utils.git_shell._git_version") as git_version:
        git(command)
    git_version.assert_not_called()


def test_get_list_commit_SHA_fails_when_git_is_too_old(tmp_path):
    """
    GIVEN a repository and a git older than 2.24
    WHEN get_list_commit_SHA() is called
    THEN it raises instead of returning an empty list, so that no hook passes
    without scanning
    """
    repo = Repository.create(tmp_path / "repo")
    repo.create_commit()

    with cd(str(repo.path)), patch(
        "ggshield.utils.git_shell._git_version",
        return_value=_GitVersion((1, 8), "1.8.3.1"),
    ):
        with pytest.raises(GitTooOldError, match="Found git 1.8.3.1"):
            get_list_commit_SHA("HEAD~1...HEAD")
