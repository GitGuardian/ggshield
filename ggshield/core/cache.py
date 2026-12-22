import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, List

from ggshield.core import ui
from ggshield.core.constants import CACHE_PATH
from ggshield.core.errors import UnexpectedError
from ggshield.core.types import IgnoredMatch
from ggshield.utils.git_shell import gitignore, is_gitignored


SECRETS_CACHE_KEY = "last_found_secrets"


class Cache:
    def __init__(self) -> None:
        self.cache_path = Path(CACHE_PATH)
        self.last_found_secrets: List[IgnoredMatch] = []
        # The batches of a commit range scan in threads and share this cache
        self._lock = threading.Lock()
        self._scan_started = False
        self.purge()
        self.load_cache()

    def load_cache(self) -> None:
        if self.cache_path.is_file() and is_gitignored(self.cache_path) is False:
            gitignore(self.cache_path)

        if not self.cache_path.is_file() or self.cache_path.stat().st_size == 0:
            return

        try:
            f = self.cache_path.open()
        except PermissionError:
            # Hotfix: for the time being we skip cache handling if permission denied
            return
        with f:
            try:
                _cache: Dict[str, Any] = json.load(f)
            except Exception as e:
                raise UnexpectedError(
                    f"Parsing error while reading {self.cache_path}:\n{str(e)}"
                )
        self.update_cache(**_cache)

    def update_cache(self, **kwargs: Any) -> None:
        if SECRETS_CACHE_KEY in kwargs:
            self.last_found_secrets = [
                IgnoredMatch.from_dict(secret)
                for secret in kwargs.pop(SECRETS_CACHE_KEY)
            ]
        if kwargs:
            for key in kwargs.keys():
                ui.display_warning(f'Unrecognized key in cache "{key}"')

    def to_dict(self) -> Dict[str, Any]:
        return {
            SECRETS_CACHE_KEY: [secret.to_dict() for secret in self.last_found_secrets]
        }

    def save(self) -> None:
        with self._lock:
            if not self.last_found_secrets:
                # if there are no found secrets, don't modify the cache file
                return
            try:
                fd = os.open(
                    str(self.cache_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
                )
                f = os.fdopen(fd, "w")
            except OSError:
                # Hotfix: for the time being we skip cache handling if permission denied
                return
            with f:
                try:
                    json.dump(self.to_dict(), f)
                except Exception as e:
                    raise UnexpectedError(
                        f"Failed to save cache in {self.cache_path}:\n{str(e)}"
                    )

    def purge(self) -> None:
        self.last_found_secrets = []

    def start_scan(self) -> None:
        """Forget the secrets found by an earlier command, once: the scans of one
        command add to the same list."""
        with self._lock:
            if not self._scan_started:
                self._scan_started = True
                self.purge()

    def add_found_policy_break(
        self, break_type: str, ignore_sha: str, filename: str
    ) -> None:
        with self._lock:
            if not any(
                last_found.match == ignore_sha for last_found in self.last_found_secrets
            ):
                self.last_found_secrets.append(
                    IgnoredMatch(
                        name=f"{break_type} - {filename}",
                        match=ignore_sha,
                    )
                )


class ReadOnlyCache(Cache):
    """
    A version of Cache which does not write anything to the disk.
    """

    def save(self) -> None:  # pragma: no cover
        return None
