from pathlib import Path

import pytest
from click import UsageError

from ggshield.cmd.utils.files import check_directory_not_ignored
from ggshield.core.filter import init_exclusion_regexes


def test_check_directory_not_ignored_ignores_directories_above_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    GIVEN a project stored under a directory named `tmp`
    AND a `tmp/**` exclusion pattern
    WHEN checking the directories given to a scan
    THEN the project itself can be scanned
    AND its own `tmp` directory cannot
    """
    project = tmp_path / "tmp" / "proj"
    (project / "src").mkdir(parents=True)
    (project / "tmp").mkdir()
    monkeypatch.chdir(project)
    regexes = init_exclusion_regexes(["tmp/**"])

    check_directory_not_ignored(Path("."), regexes)
    check_directory_not_ignored(Path("src"), regexes)
    check_directory_not_ignored(project / "src", regexes)
    with pytest.raises(UsageError):
        check_directory_not_ignored(Path("tmp"), regexes)
