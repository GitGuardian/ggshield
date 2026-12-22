"""Tests of the sandbox: seeding and the written-files snapshot (no ggshield
involved)."""

import json
import os
from pathlib import Path

import pytest

from tests.contract.harness.placeholders import Placeholders
from tests.contract.harness.sandbox import Sandbox, changes


posix_only = pytest.mark.skipif(os.name == "nt", reason="no POSIX file modes")
# Root reads and writes whatever the permissions say
restricted_user_only = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0,
    reason="no POSIX file modes, or root ignores them",
)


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


@posix_only
def test_seeded_auth_config_gets_the_mode_ggshield_writes(tmp_path: Path) -> None:
    """
    GIVEN an auth_config.yaml in the config input folder, and a file of the same
      name in another input folder
    WHEN they are copied into a sandbox, and the first is written back unchanged
      with mode 0600, as ggshield saves it
    THEN the auth_config.yaml of config/ gets 0600, the other one 0644, and the
      unchanged write is not reported
    """
    test_folder = tmp_path / "test"
    for folder in ("config", "work"):
        (test_folder / folder).mkdir(parents=True)
        (test_folder / folder / "auth_config.yaml").write_text("instances: []\n")

    sandbox = Sandbox.create(tmp_path / "sandbox")
    sandbox.seed(test_folder, lambda text: text)
    before = sandbox.snapshot()
    auth_config = sandbox.config / "auth_config.yaml"
    auth_config.write_text("instances: []\n")
    auth_config.chmod(0o600)

    assert auth_config.stat().st_mode & 0o777 == 0o600
    assert (sandbox.work / "auth_config.yaml").stat().st_mode & 0o777 == 0o644
    assert changes(before, sandbox.snapshot()) == ({}, [])


@pytest.mark.parametrize("linesep", ["\n", "\r\n"])
def test_seeded_auth_config_gets_the_line_endings_ggshield_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linesep: str
) -> None:
    """
    GIVEN an auth_config.yaml with LF line endings in the config input folder,
      and a file of the same name in another input folder
    WHEN they are copied into a sandbox on a platform whose line separator is
      LF or CRLF
    THEN the auth_config.yaml of config/ gets the line endings of the platform,
      and the other one is copied as is
    """
    monkeypatch.setattr(os, "linesep", linesep)
    test_folder = tmp_path / "test"
    for folder in ("config", "work"):
        (test_folder / folder).mkdir(parents=True)
        (test_folder / folder / "auth_config.yaml").write_bytes(b"a: 1\nb: 2\n")

    sandbox = Sandbox.create(tmp_path / "sandbox")
    sandbox.seed(test_folder, lambda text: text)

    expected = f"a: 1{linesep}b: 2{linesep}".encode()
    assert (sandbox.config / "auth_config.yaml").read_bytes() == expected
    assert (sandbox.work / "auth_config.yaml").read_bytes() == b"a: 1\nb: 2\n"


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


@posix_only
def test_symbolic_links_are_left_out_and_targets_reported(tmp_path: Path) -> None:
    """
    GIVEN a symbolic link to a file, a dangling one and one looping to its folder
    WHEN the command writes through the first link
    THEN only the target is reported, and the links are not followed
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    (sandbox.work / "target.txt").write_text("before")
    (sandbox.work / "link.txt").symlink_to("target.txt")
    (sandbox.work / "dangling.txt").symlink_to("missing.txt")
    (sandbox.work / "loop").symlink_to(".")
    before = sandbox.snapshot()

    (sandbox.work / "link.txt").write_text("after")
    written, deleted = changes(before, sandbox.snapshot())

    assert [key for key in before if key.startswith("work/")] == ["work/target.txt"]
    assert {key: data for key, (data, _) in written.items()} == {
        "work/target.txt": b"after"
    }
    assert deleted == []


@restricted_user_only
def test_unreadable_folder_is_skipped_and_permissions_restored(
    tmp_path: Path,
) -> None:
    """
    GIVEN a sandbox with a folder made unreadable, as a chmod setup step does
    WHEN it is snapshot, then its permissions are restored
    THEN the snapshot skips the folder, and it can be read again afterwards
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    locked = sandbox.work / "locked" / "inner"
    locked.mkdir(parents=True)
    (locked / "secret.txt").write_text("x")
    (sandbox.work / "locked").chmod(0o000)

    try:
        assert "work/locked/inner/secret.txt" not in sandbox.snapshot()
    finally:
        sandbox.restore_permissions()

    assert (locked / "secret.txt").read_text() == "x"
    assert (sandbox.work / "locked").stat().st_mode & 0o777 == 0o700


@posix_only
def test_restoring_permissions_keeps_other_bits(tmp_path: Path) -> None:
    """
    GIVEN folders with modes 0500 (set up with chmod) and 0750
    WHEN permissions are restored
    THEN only the owner's missing bits are added: 0700 and 0750
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    (sandbox.work / "read_only").mkdir(mode=0o500)
    (sandbox.work / "group").mkdir()
    (sandbox.work / "group").chmod(0o750)

    sandbox.restore_permissions()

    assert (sandbox.work / "read_only").stat().st_mode & 0o777 == 0o700
    assert (sandbox.work / "group").stat().st_mode & 0o777 == 0o750


@posix_only
def test_fifo_is_left_out_of_the_snapshot(tmp_path: Path) -> None:
    """
    GIVEN a FIFO in the sandbox, with no writer
    WHEN the sandbox is snapshot
    THEN the FIFO is neither listed nor opened (which would block)
    """
    sandbox = Sandbox.create(tmp_path / "sandbox")
    os.mkfifo(sandbox.work / "pipe")

    assert not any(key.startswith("work/") for key in sandbox.snapshot())


def test_docker_layer_cache_is_seeded_and_reported(tmp_path: Path) -> None:
    """
    GIVEN a test with a cache/ folder holding the docker layer cache
    WHEN the sandbox is seeded and the command updates that cache
    THEN the seeded file is in the cache, and its change is reported as
    cache/<path>, unlike other files of the cache
    """
    seeded = tmp_path / "test" / "cache" / "docker"
    seeded.mkdir(parents=True)
    (seeded / "0.0.0-test.json").write_text('["sha256:aa"]')
    sandbox = Sandbox.create(tmp_path / "sandbox")
    sandbox.seed(tmp_path / "test", Placeholders({}).expand)
    before = sandbox.snapshot()

    (sandbox.cache / "docker" / "0.0.0-test.json").write_text(
        '["sha256:aa", "sha256:bb"]'
    )
    (sandbox.cache / "other.json").write_text("ignored")
    written, deleted = changes(before, sandbox.snapshot())

    assert {key: data for key, (data, _) in written.items()} == {
        "cache/docker/0.0.0-test.json": b'["sha256:aa", "sha256:bb"]'
    }
    assert deleted == []
