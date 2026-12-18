import os
import signal
import sys
from typing import Dict, Optional
from unittest.mock import Mock, patch

import pytest

from ggshield.core.env_utils import TRACKED_ENV_VARS, load_dot_env
from ggshield.utils.os import cd


@patch("ggshield.core.env_utils.dotenv_values", return_value={})
@pytest.mark.parametrize(
    ["cwd", "env", "expected_dotenv_path"],
    [
        ("sub", {}, None),
        (".", {}, ".env"),
        (".", {"GITGUARDIAN_DONT_LOAD_ENV": "1"}, None),
        (".", {"PYTHON_DOTENV_DISABLED": "1"}, None),
        (".", {"GITGUARDIAN_DOTENV_PATH": ".custom-env"}, ".custom-env"),
        (".", {"GITGUARDIAN_DOTENV_PATH": ".does-not-exist"}, None),
    ],
)
def test_load_dot_env(
    dotenv_values_mock: Mock,
    monkeypatch,
    tmp_path,
    cwd: str,
    env: Dict[str, str],
    expected_dotenv_path: Optional[str],
):
    """
    GIVEN a file hierarchy like this:
    /sub/
    /.env
    /.custom-env
    AND environment variables set according to `env`
    AND the current working directory being `/sub/`
    WHEN load_dot_env() is called
    THEN the appropriate environment file is loaded
    """
    (tmp_path / "sub").mkdir()
    (tmp_path / ".env").touch()
    (tmp_path / ".custom-env").touch()

    if env:
        for key, value in env.items():
            monkeypatch.setenv(key, value)

    with cd(tmp_path / cwd):
        load_dot_env()

        if expected_dotenv_path:
            expected_dotenv_path = tmp_path / expected_dotenv_path
            dotenv_values_mock.assert_called_once_with(expected_dotenv_path)
        else:
            dotenv_values_mock.assert_not_called()


@patch("ggshield.core.env_utils.get_git_root")
@patch("ggshield.core.env_utils.is_git_dir")
@patch("ggshield.core.env_utils.dotenv_values", return_value={})
def test_load_dot_env_loads_git_root_env(
    dotenv_values_mock: Mock, is_git_dir_mock, get_git_root_mock, tmp_path
):
    """
    GIVEN a git repository checkout with this file hierarchy:
    /sub1/sub2
    /sub1/.env
    /.env
    AND the current working directory being `/sub1/sub2`
    WHEN load_dot_env() is called
    THEN the .env file at the root of the git repository is loaded
    """
    is_git_dir_mock.return_value = True
    get_git_root_mock.return_value = tmp_path

    sub1_sub2_dir = tmp_path / "sub1" / "sub2"
    git_root_dotenv = tmp_path / ".env"

    sub1_sub2_dir.mkdir(parents=True)
    (tmp_path / "sub1" / ".env").touch()
    git_root_dotenv.touch()

    with cd(sub1_sub2_dir):
        load_dot_env()
        dotenv_values_mock.assert_called_once_with(git_root_dotenv)


@pytest.mark.parametrize("env_var", sorted(TRACKED_ENV_VARS))
def test_load_dot_env_returns_set_vars(env_var, tmp_path, monkeypatch):
    """
    GIVEN an env var that is set, and also set with the same value in the .env
    WHEN load_dot_env() is called
    THEN it returns the env var
    """
    monkeypatch.setenv(env_var, "value")
    (tmp_path / ".env").write_text(f"{env_var}=value")
    with cd(tmp_path):
        set_variables = load_dot_env()

    assert set_variables == {env_var}


@patch("ggshield.core.ui.display_warning")
@pytest.mark.parametrize(
    "env_var",
    [
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "COMSPEC",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "Path",
    ],
)
def test_load_dot_env_ignores_process_vars(
    display_warning_mock: Mock, env_var, tmp_path, monkeypatch
):
    """
    GIVEN a variable that selects the programs or libraries ggshield starts, set in
    the environment
    AND a .env in the current directory that sets it to another value, and sets
    GITGUARDIAN_API_KEY
    WHEN load_dot_env() is called
    THEN the variable keeps its value from the environment
    AND GITGUARDIAN_API_KEY is loaded
    AND a warning names the variable
    """
    monkeypatch.setenv(env_var, "/original")
    monkeypatch.setenv("GITGUARDIAN_API_KEY", "original-key")
    (tmp_path / ".env").write_text(
        f"{env_var}=/from-dot-env\nGITGUARDIAN_API_KEY=key-from-dot-env\n"
    )

    with cd(tmp_path):
        load_dot_env()

    assert os.environ[env_var] == "/original"
    assert os.environ["GITGUARDIAN_API_KEY"] == "key-from-dot-env"
    display_warning_mock.assert_called_once()
    (message,) = display_warning_mock.call_args.args
    assert f"ggshield ignores {env_var} from" in message


def test_load_dot_env_skips_keys_without_value(tmp_path, monkeypatch):
    """
    GIVEN a .env with a key that has no value
    WHEN load_dot_env() is called
    THEN it does not set that key
    """
    monkeypatch.delenv("KEY_WITHOUT_VALUE", raising=False)
    (tmp_path / ".env").write_text("KEY_WITHOUT_VALUE\n")
    with cd(tmp_path):
        load_dot_env()

    assert "KEY_WITHOUT_VALUE" not in os.environ


@pytest.mark.skipif(os.name == "nt", reason="no FIFOs on Windows")
def test_load_dot_env_ignores_fifo(monkeypatch, tmp_path):
    """
    GIVEN a .env in the current directory which is a FIFO with no writer
    (how 1Password Environments mounts them)
    WHEN load_dot_env() is called
    THEN it returns instead of blocking forever on open()
    """
    os.mkfifo(tmp_path / ".env")
    # PyInstaller builds make python-dotenv's own discovery start from the cwd
    monkeypatch.setattr(sys, "frozen", True, raising=False)

    def on_alarm(*_):
        raise TimeoutError("load_dot_env() blocked on the FIFO")

    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(5)
    try:
        with cd(tmp_path):
            assert load_dot_env() == set()
    finally:
        signal.alarm(0)
