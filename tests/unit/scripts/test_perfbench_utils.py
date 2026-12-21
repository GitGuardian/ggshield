import subprocess

import perfbench_utils
import pytest
from perfbench_utils import find_latest_prod_version


@pytest.fixture
def tags(monkeypatch):
    """Make `git tag --list` return the given tags, newest first"""

    def set_tags(*names: str) -> None:
        def fake_check_run(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout="\n".join(names) + "\n")

        monkeypatch.setattr(perfbench_utils, "check_run", fake_check_run)

    return set_tags


@pytest.fixture
def published(monkeypatch):
    """Make PyPI serve the given versions"""

    def set_published(*versions: str) -> None:
        monkeypatch.setattr(
            perfbench_utils, "get_published_versions", lambda: set(versions)
        )

    return set_published


def test_latest_tag_is_used_when_published(tags, published):
    """
    GIVEN a newest tag whose release is on PyPI
    WHEN find_latest_prod_version() is called
    THEN it returns that release
    """
    tags("v1.58.0rc3", "v1.58.0rc2", "v1.57.0")
    published("1.57.0", "1.58.0rc2", "1.58.0rc3")

    assert find_latest_prod_version() == "1.58.0rc3"


def test_unpublished_tags_are_skipped(tags, published):
    """
    GIVEN newest tags whose releases are not on PyPI yet
    WHEN find_latest_prod_version() is called
    THEN it returns the newest tag PyPI serves, so the install cannot fail
    """
    tags("v1.58.0rc3", "v1.58.0rc2", "v1.57.0")
    published("1.56.0", "1.57.0")

    assert find_latest_prod_version() == "1.57.0"


def test_fails_when_no_tag_is_published(tags, published):
    """
    GIVEN no tag with a release on PyPI
    WHEN find_latest_prod_version() is called
    THEN it exits
    """
    tags("v1.58.0rc3")
    published("1.57.0")

    with pytest.raises(SystemExit):
        find_latest_prod_version()


def test_final_release_sorts_above_its_release_candidates(
    tmp_path, monkeypatch, published
):
    """
    GIVEN a final release and its release candidate, both on PyPI, below
    unpublished tags
    WHEN find_latest_prod_version() is called
    THEN it returns the final release
    """
    monkeypatch.chdir(tmp_path)

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], input="", check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    tree = git("mktree")
    commit = git(
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "commit-tree",
        tree,
        "-m",
        "x",
    )
    for tag in ("v1.57.0rc1", "v1.57.0", "v1.58.0rc1"):
        git("tag", "--no-sign", tag, commit)
    published("1.57.0rc1", "1.57.0")

    assert find_latest_prod_version() == "1.57.0"
