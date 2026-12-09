from pathlib import Path
from typing import Pattern, Set

from click import UsageError

from ggshield.core.dirs import get_project_root_dir
from ggshield.utils.files import is_path_excluded
from ggshield.utils.git_shell import GitExecutableNotFound


def check_directory_not_ignored(directory: Path, exclusion_regexes: Set[Pattern[str]]):
    # The patterns are relative to the project, so test the path relative to it
    try:
        root = get_project_root_dir(Path())
    except GitExecutableNotFound:
        root = Path().resolve()
    if is_path_excluded(directory, exclusion_regexes, root=root):
        raise UsageError("An ignored file or directory cannot be scanned.")
