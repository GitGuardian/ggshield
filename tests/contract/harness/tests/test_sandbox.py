"""Tests of the sandbox: seeding and the written-files snapshot (no ggshield
involved)."""

import json
import os
from pathlib import Path

import pytest

from tests.contract.harness.placeholders import Placeholders
from tests.contract.harness.sandbox import Sandbox, changes


posix_only = pytest.mark.skipif(os.name == "nt", reason="no POSIX file modes")


def test_only_created_changed_and_deleted_files_are_reported(tmp_path: Path) -> None:
    """
    GIVEN a sandbox with files in work/ and config/, and one in the cache
    WHEN some are created, changed, deleted or left alone
    THEN only the differences are reported, and the cache is ignored
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    (sandbox.work / "same.txt").write_text("same")
    (sandbox.work / "changed.txt").write_text("before")
    (sandbox.config / "removed.yaml").write_text("x: 1")
    before = sandbox.snapshot()

    (sandbox.work / "changed.txt").write_text("after")
    (sandbox.home / ".gitguardian.yaml").write_text("version: 2")
    (sandbox.config / "removed.yaml").unlink()
    (sandbox.cache / "auth_check.yaml").write_text("ignored")
    written, deleted = changes(before, sandbox.snapshot())

    assert {key: data for key, (data, _) in written.items()} == {
        "work/changed.txt": b"after",
        "home/.gitguardian.yaml": b"version: 2",
    }
    assert deleted == ["config/removed.yaml"]


@posix_only
def test_permission_only_change_counts_as_written(tmp_path: Path) -> None:
    """
    GIVEN a file in the sandbox
    WHEN only its permissions change
    THEN it is reported as written, with its new mode
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    token_file = sandbox.config / "auth_config.yaml"
    token_file.write_text("instances: []")
    token_file.chmod(0o644)
    before = sandbox.snapshot()

    token_file.chmod(0o600)
    written, _ = changes(before, sandbox.snapshot())

    assert written == {"config/auth_config.yaml": (b"instances: []", 0o600)}


def test_seeded_file_is_reported_only_when_the_command_changes_it(
    tmp_path: Path,
) -> None:
    """
    GIVEN a file seeded into the sandbox from an input folder (config/)
    WHEN the command leaves it as is, then rewrites it
    THEN it is reported as written only after the rewrite
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    seeded = tmp_path / "test" / "config"
    seeded.mkdir(parents=True)
    (seeded / "auth_config.yaml").write_text("instances: []\n")
    sandbox.seed(tmp_path / "test", lambda text: text)
    before = sandbox.snapshot()

    untouched, _ = changes(before, sandbox.snapshot())
    (sandbox.config / "auth_config.yaml").write_text("default_token_lifetime: 30\n")
    rewritten, _ = changes(before, sandbox.snapshot())

    assert untouched == {}
    assert list(rewritten) == ["config/auth_config.yaml"]


def test_placeholders_are_json_escaped_in_seeded_json_files(tmp_path: Path) -> None:
    """
    GIVEN a placeholder holding a Windows path, used in a seeded .json file and
      in another text file
    WHEN the sandbox is seeded
    THEN the .json file gets the path escaped, so it still parses, and the
      other file gets it as is
    """
    path = r"D:\a\ggshield\ggshield.exe"
    placeholders = Placeholders({"ggshield": path})
    sandbox = Sandbox.create(tmp_path / "sandbox")
    seeded = tmp_path / "test" / "home"
    seeded.mkdir(parents=True)
    (seeded / "hooks.json").write_text('{"command": "{{ggshield}} secret scan"}\n')
    (seeded / "hooks.toml").write_text("command = '{{ggshield}} secret scan'\n")

    sandbox.seed(tmp_path / "test", placeholders.expand)

    hooks = json.loads((sandbox.home / "hooks.json").read_text())
    assert hooks == {"command": f"{path} secret scan"}
    assert (sandbox.home / "hooks.toml").read_text() == (
        f"command = '{path} secret scan'\n"
    )


@posix_only
def test_seeded_files_get_git_modes_whatever_the_checkout(tmp_path: Path) -> None:
    """
    GIVEN input files checked out with umask 002 (0664, and 0775 for a script)
    WHEN they are copied into a sandbox
    THEN they get the modes git stores: 0644, and 0755 for the executable one
    """
    test_folder = tmp_path / "test"
    (test_folder / "home").mkdir(parents=True)
    config = test_folder / "home" / ".gitguardian.yaml"
    config.write_text("version: 2\n")
    config.chmod(0o664)
    script = test_folder / "home" / "hook.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o775)

    sandbox = Sandbox.create(tmp_path / "sandbox")
    sandbox.seed(test_folder, lambda text: text)

    assert (sandbox.home / ".gitguardian.yaml").stat().st_mode & 0o777 == 0o644
    assert (sandbox.home / "hook.sh").stat().st_mode & 0o777 == 0o755


def test_only_config_and_hooks_are_tracked_in_git_folder(tmp_path: Path) -> None:
    """
    GIVEN a repository in the sandbox
    WHEN the command refreshes the index, writes a log, and adds a hook and a
    config entry
    THEN only the hook and the config are reported
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    git = sandbox.work / ".git"
    (git / "logs").mkdir(parents=True)
    (git / "hooks").mkdir()
    (git / "index").write_bytes(b"before")
    (git / "config").write_text("[core]\n")
    before = sandbox.snapshot()

    (git / "index").write_bytes(b"after")
    (git / "logs" / "HEAD").write_text("entry\n")
    (git / "hooks" / "pre-push").write_text("#!/bin/sh\n")
    (git / "config").write_text("[core]\n[ggshield]\n")
    written, deleted = changes(before, sandbox.snapshot())

    assert sorted(written) == ["work/.git/config", "work/.git/hooks/pre-push"]
    assert deleted == []
