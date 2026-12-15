"""Tests of the contract test environment (no ggshield involved)."""

import subprocess
from pathlib import Path

import pytest

from tests.contract.harness.environment import FAKE_API_KEY, build_env
from tests.contract.harness.sandbox import Sandbox


def test_every_api_url_points_at_the_mock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    GIVEN the environment built for a test
    AND a developer environment with GitGuardian settings and an XDG config folder
    THEN both the GitGuardian API and HasMySecretLeaked point at the mock,
    the fake key replaces the developer's, and nothing else leaks in
    """
    monkeypatch.setenv("GITGUARDIAN_INSTANCE", "https://real.example.com")
    monkeypatch.setenv("GITGUARDIAN_API_KEY", "developer-key")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "real-config"))
    sandbox = Sandbox.create(tmp_path / "sandbox")
    env = build_env(sandbox, "http://localhost:1234")

    assert env["GITGUARDIAN_API_URL"] == "http://localhost:1234"
    assert env["GITGUARDIAN_HMSL_URL"] == "http://localhost:1234"
    assert env["GITGUARDIAN_API_KEY"] == FAKE_API_KEY
    assert "GITGUARDIAN_INSTANCE" not in env
    assert "GITGUARDIAN_SAAS_URL" not in env
    assert "XDG_CONFIG_HOME" not in env


def test_git_does_not_look_above_the_sandbox(tmp_path: Path) -> None:
    """
    GIVEN a sandbox inside a git repository
    WHEN git looks for a repository in {{work}}
    THEN it finds none
    """
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    sandbox = Sandbox.create(tmp_path / "sandbox")
    env = build_env(sandbox, "http://localhost:1234")

    proc = subprocess.run(
        ["git", "rev-parse", "--git-dir"],
        cwd=sandbox.work,
        env=env,
        capture_output=True,
        text=True,
    )

    assert proc.returncode != 0
    assert "not a git repository" in proc.stderr
