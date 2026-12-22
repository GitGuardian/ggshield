"""The temporary folders of one test run, and what the command changes in them.

    <root>/       {{tmp}}, also TMPDIR
      work/       {{work}}, where setup and the command run (the command in its
                  `cwd` subfolder, if test.yaml has one)
      home/       {{home}}
      config/     {{config}}
      cache/      {{cache}}
      data/       {{data}}

work, home, config and data are tracked: a test seeds them from its input
folders of the same name, and what the command writes there is recorded under
expected/files/<folder>/<path>. The cache is not, but for the folders in
TRACKED_CACHE_FOLDERS: the harness writes there itself (update_check.yaml) and
ggshield keeps run-specific caches. A test may seed it from its cache/ folder
(the layers `secret scan docker` already scanned).

The command runs with umask 022, so file modes are the same on every machine.
Not checked on Windows (no POSIX modes). On Windows, only the user, SYSTEM and
the Administrators can write in <root>, as in a user profile: ggshield refuses
to read a credential file that others can write.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Tuple

from . import machine_identity
from .files import decode_text, write_utf8


TRACKED_FOLDERS = ("work", "home", "config", "data")

# Folders of the cache whose files are compared like those of TRACKED_FOLDERS,
# as cache/<path>: what ggshield keeps between runs, which a port must read and
# write the same way (docker/: the layers already scanned)
TRACKED_CACHE_FOLDERS = ("docker",)

# The file of logged-in instances, in the config folder
AUTH_CONFIG = "auth_config.yaml"

# File content and permission bits (e.g. 0o600)
FileState = Tuple[bytes, int]

# POSIX permissions exist: modes are recorded and compared
CHECKS_PERMISSIONS = os.name != "nt"

# umask the command runs with, so modes do not depend on the machine
COMMAND_UMASK = 0o022


@dataclass
class Sandbox:
    root: Path

    @property
    def work(self) -> Path:
        return self.root / "work"

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def config(self) -> Path:
        return self.root / "config"

    @property
    def cache(self) -> Path:
        return self.root / "cache"

    @property
    def data(self) -> Path:
        return self.root / "data"

    def tracked(self) -> Dict[str, Path]:
        return {name: self.root / name for name in TRACKED_FOLDERS}

    @classmethod
    def create(cls, root: Path, inherits_access: bool = False) -> Sandbox:
        """`inherits_access`: `root` was made in a folder that restrict_to_user()
        already restricted, and has the same access through inheritance."""
        sandbox = cls(root)
        if os.name == "nt" and not inherits_access:
            root.mkdir(parents=True, exist_ok=True)
            restrict_to_user(root)
        for path in [*sandbox.tracked().values(), sandbox.cache]:
            path.mkdir(parents=True)
        # ggshield checks GitHub for a newer version after most commands, unless it
        # did so in the last 24 hours. Pretend it just did, without touching the
        # command line (adding --no-check-for-updates would change the argv, which
        # the Rust dispatcher matches exactly).
        write_utf8(sandbox.cache / "update_check.yaml", f"check-at: {time.time()}\n")
        machine_identity.seed_machine_id(sandbox.home)
        return sandbox

    def seed(self, test_folder: Path, expand: Callable[..., str]) -> None:
        """Copy the test's input folders into the tracked folders of the same
        name, expanding placeholders in UTF-8 text files only (with forward
        slashes in git config files, see is_git_config(), and JSON-escaped in
        .json files).

        Copied files get the modes git stores (0644, or 0755 when executable),
        not the ones of the checkout, which depend on the umask of whoever
        cloned the repo: a file the command rewrites keeps its mode.
        config/auth_config.yaml is written as ggshield writes it, with mode
        0600 and the line endings of the platform (CRLF on Windows): a command
        that writes it back unchanged does not change it."""
        for name, destination in {**self.tracked(), "cache": self.cache}.items():
            source = test_folder / name
            if not source.is_dir():
                continue
            shutil.copytree(source, destination, dirs_exist_ok=True)
            for path in destination.rglob("*"):
                if not path.is_file():
                    continue
                is_auth_config = path == self.config / AUTH_CONFIG
                if CHECKS_PERMISSIONS:
                    executable = path.stat().st_mode & stat.S_IXUSR
                    if is_auth_config:
                        path.chmod(0o600)
                    else:
                        path.chmod(0o755 if executable else 0o644)
                if is_auth_config:
                    _use_native_line_endings(path)
                data = path.read_bytes()
                if b"{{" not in data:
                    continue
                text = decode_text(data)
                if text is None:
                    continue  # binary file: copied as is
                path.write_bytes(
                    expand(
                        text,
                        posix=is_git_config(path.name),
                        json_text=path.suffix == ".json",
                    ).encode("utf-8")
                )

    def snapshot(self) -> Dict[str, FileState]:
        """Every file in the tracked folders, keyed `<folder>/<posix path>`.
        In a .git folder, only what ggshield writes is kept (see _is_tracked).
        Symbolic links are left out: a file written through one is reported at
        its target. Folders that can't be read (set up with chmod) are skipped;
        a file that can't be read raises PermissionError."""
        files: Dict[str, FileState] = {}
        for name, root in self.tracked().items():
            for path in root.rglob("*"):
                relative = path.relative_to(root).as_posix()
                if path.is_symlink():
                    continue
                if path.is_file() and _is_tracked(relative):
                    files[f"{name}/{relative}"] = (
                        path.read_bytes(),
                        stat.S_IMODE(path.stat().st_mode),
                    )
        for folder in TRACKED_CACHE_FOLDERS:
            for path in (self.cache / folder).rglob("*"):
                if path.is_file() and not path.is_symlink():
                    relative = path.relative_to(self.cache).as_posix()
                    files[f"cache/{relative}"] = (
                        path.read_bytes(),
                        stat.S_IMODE(path.stat().st_mode),
                    )
        return files

    @contextmanager
    def permissions_restored(self) -> Iterator[None]:
        """Run the block, then give back the permissions setup steps took
        away, whatever happens in it."""
        try:
            yield
        finally:
            self.restore_permissions()

    def restore_permissions(self) -> None:
        """Give back the permissions setup steps took away (chmod), so the
        sandbox can be inspected and removed: folders get the owner's read,
        write and search bits back, other bits are kept. Not on Windows, where
        setup steps can't change permissions."""
        if not CHECKS_PERMISSIONS:
            return
        for folder, subfolders, _ in os.walk(self.root):
            for name in subfolders:
                path = Path(folder) / name
                if not path.is_symlink():
                    path.chmod(stat.S_IMODE(path.stat().st_mode) | 0o700)


def make_root(parent: Path, name: str) -> Path:
    """A new, empty `parent/name` with the access of `parent`. Not made with
    mode 0o700 on Windows, where Python 3.13 gives such a folder its own access
    list instead of inheriting one."""
    root = parent / name
    root.mkdir(mode=0o777 if os.name == "nt" else 0o700)
    return root


# Well-known SIDs of SYSTEM and of the Administrators group
_WINDOWS_TRUSTED_SIDS = ("S-1-5-18", "S-1-5-32-544")


def is_git_config(name: str) -> bool:
    """A git config file (.gitconfig, system-gitconfig). On Windows, the paths
    in them are seeded with forward slashes, and the `hooksPath` values the
    command writes (escaped as `C:\\\\Users\\\\...`) are recorded with forward
    slashes: git reads both the same, and the recordings stay the same on every
    OS."""
    return name.endswith("gitconfig")


def restrict_to_user(root: Path) -> None:
    """Let only the current user, SYSTEM and the Administrators write in `root`
    and in what is created in it later. A temporary folder can inherit write
    access for other users, such as on CI runners, or have its own (Python 3.13
    gives a folder made with mode 0o700 a write access for OWNER RIGHTS)."""
    output = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    user_sid = output.strip().split(",")[-1].strip('"')
    grants: List[str] = []
    for sid in (user_sid, *_WINDOWS_TRUSTED_SIDS):
        grants += ["/grant:r", f"*{sid}:(OI)(CI)F"]
    subprocess.run(["icacls", str(root), "/reset"], check=True, capture_output=True)
    subprocess.run(
        ["icacls", str(root), "/inheritance:r", *grants],
        check=True,
        capture_output=True,
    )


# What ggshield writes in a .git folder (config entries, hooks). The rest
# (index, logs, refs, objects) changes whenever git runs, e.g. `git status`
# refreshes the index, and would make tests flaky.
_GIT_TRACKED = ("config", "hooks")


def _is_tracked(relative: str) -> bool:
    parts = relative.split("/")
    if ".git" not in parts:
        return True
    inside = parts[parts.index(".git") + 1 :]
    return bool(inside) and inside[0] in _GIT_TRACKED


def _use_native_line_endings(path: Path) -> None:
    """Rewrite a text file with the line endings Python writes in text mode on
    this platform. Fixtures are stored with LF."""
    data = path.read_bytes()
    native = data.replace(b"\r\n", b"\n").replace(b"\n", os.linesep.encode())
    if native != data:
        path.write_bytes(native)


def changes(
    before: Dict[str, FileState], after: Dict[str, FileState]
) -> Tuple[Dict[str, FileState], List[str]]:
    """Files created or changed (content or permissions), and files deleted,
    between two snapshots."""
    written = {key: state for key, state in after.items() if before.get(key) != state}
    deleted = sorted(key for key in before if key not in after)
    return written, deleted
