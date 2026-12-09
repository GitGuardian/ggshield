from pathlib import Path
from typing import Pattern, Set

from click import UsageError

from ggshield.core.dirs import get_project_root_dir
from ggshield.utils.files import is_path_excluded
from ggshield.utils.git_shell import GitExecutableNotFound


def get_exclusion_root() -> Path:
    """
    The directory exclusion patterns are relative to: the project root, where the
    local config is loaded from (see `find_local_config_path()`).
    """
    try:
        return get_project_root_dir(Path())
    except GitExecutableNotFound:
        return Path().resolve()


def check_directory_not_ignored(
    directory: Path, exclusion_regexes: Set[Pattern[str]], root: Path
) -> None:
    """
    Raise a UsageError if `directory`, tested relative to the project root `root`,
    is excluded.
    """
    if is_path_excluded(directory, exclusion_regexes, root=root):
        raise UsageError("An ignored file or directory cannot be scanned.")
