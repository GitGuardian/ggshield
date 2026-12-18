import logging
import os
from pathlib import Path
from typing import Optional, Set

from dotenv import dotenv_values

from ggshield.core import ui
from ggshield.utils.git_shell import get_git_root, is_git_available, is_git_dir
from ggshield.utils.os import getenv_bool


TRACKED_ENV_VARS = {
    "GITGUARDIAN_INSTANCE",
    "GITGUARDIAN_API_URL",
    "GITGUARDIAN_API_KEY",
    "GITGUARDIAN_GIT_REMOTE_FALLBACK_URL",
}

# A .env must not choose the programs and libraries ggshield starts.
DOT_ENV_IGNORED_VARS = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
}

logger = logging.getLogger(__name__)


def _find_dot_env(*, search: bool = True) -> Optional[Path]:
    """Look for a .env to load, returns its path if found.

    Without `search`, only the file named by GITGUARDIAN_DOTENV_PATH is returned.
    """
    if env_var := os.getenv("GITGUARDIAN_DOTENV_PATH"):
        path = Path(env_var)
        if not path.is_file():
            ui.display_error(
                "GITGUARDIAN_DOTENV_PATH does not point to a valid .env file"
            )
            return None

        return path

    return find_repository_dot_env() if search else None


def find_repository_dot_env() -> Optional[Path]:
    """The .env of the current directory, or else of the git checkout root"""
    env = Path(".env")
    if env.is_file():
        return env

    # If we are in a git checkout, look for a .env at the root of the checkout
    if is_git_available() and is_git_dir(os.getcwd()):
        env = get_git_root() / ".env"
        if env.is_file():
            return env

    return None


def load_dot_env(*, search: bool = True) -> Set[str]:
    """
    Loads .env file into os.environ, except DOT_ENV_IGNORED_VARS, with a warning.
    Without `search`, only the file named by GITGUARDIAN_DOTENV_PATH is loaded.
    Return the list of env vars that were set by the dotenv file
    among env vars in TRACKED_ENV_VARS
    """
    dont_load_env = getenv_bool("GITGUARDIAN_DONT_LOAD_ENV")
    if dont_load_env:
        logger.debug("Not loading .env, GITGUARDIAN_DONT_LOAD_ENV is set")
        return set()

    # python-dotenv's own opt-out: load_dotenv() checks it, dotenv_values() does not
    dotenv_disabled = os.getenv("PYTHON_DOTENV_DISABLED", "").casefold()
    if dotenv_disabled in {"1", "true", "t", "yes", "y"}:
        logger.debug("Not loading .env, PYTHON_DOTENV_DISABLED is set")
        return set()

    dot_env_path = _find_dot_env(search=search)
    if dot_env_path is None:
        # dotenv_values(None) would run its own discovery, which follows FIFOs and
        # can block forever on one with no writer (1Password Environments mounts).
        return set()

    dot_env_path = dot_env_path.absolute()
    logger.debug("Loading environment file %s", dot_env_path)
    values = dotenv_values(dot_env_path)
    ignored_names = []
    for name, value in values.items():
        if value is None:
            continue
        # os.environ ignores case on Windows
        if name.upper() in DOT_ENV_IGNORED_VARS:
            ignored_names.append(name)
            continue
        os.environ[name] = value

    if ignored_names:
        pronoun = "it" if len(ignored_names) == 1 else "them"
        ui.display_warning(
            f"ggshield ignores {', '.join(ignored_names)} from {dot_env_path}."
            f" Set {pronoun} in your environment."
        )

    return values.keys() & TRACKED_ENV_VARS
