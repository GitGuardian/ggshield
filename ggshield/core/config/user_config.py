import json
import logging
from dataclasses import field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID

import marshmallow_dataclass
from marshmallow import ValidationError, validate

from ggshield.core import ui
from ggshield.core.config.utils import (
    find_global_config_path,
    find_local_config_path,
    load_yaml_dict,
    remove_common_dict_items,
    replace_dash_in_keys,
    save_yaml_dict,
    update_dict_from_other,
)
from ggshield.core.config.v1_config import convert_v1_config_dict
from ggshield.core.constants import DEFAULT_API_TIMEOUT, DEFAULT_LOCAL_CONFIG_PATH
from ggshield.core.errors import ParseError, UnexpectedError, format_validation_error
from ggshield.core.types import FilteredConfig, IgnoredMatch


logger = logging.getLogger(__name__)
CURRENT_CONFIG_VERSION = 2

_IGNORE_KNOWN_SECRETS_KEY = "ignore_known_secrets"


@marshmallow_dataclass.dataclass
class SecretConfig(FilteredConfig):
    """
    Holds all user-defined secret-specific settings
    """

    show_secrets: bool = False
    ignored_detectors: Set[str] = field(default_factory=set)
    ignored_matches: List[IgnoredMatch] = field(default_factory=list)
    ignored_paths: Set[str] = field(default_factory=set)
    ignore_known_secrets: bool = False
    with_incident_details: bool = False
    # if configuration key is left unset the dashboard's remediation message is used.
    all_secrets: bool = False
    prereceive_remediation_message: str = ""
    source_uuid: Optional[UUID] = None
    # When False, pre-commit / pre-push / pre-receive / ci hooks exit 0 instead
    # of blocking git operations when the GitGuardian server is unreachable or
    # does not scan the content. Defaults to True so upgrades keep blocking behavior.
    fail_on_server_error: bool = True
    # When True, only the file name (not its full path) is sent to GitGuardian,
    # so incidents record just the filename (e.g. `config.py` instead of
    # `src/app/config.py`).
    filename_only: bool = False
    # What `secret scan ai-hook` does with an event it cannot scan: "allow" lets
    # it through with a warning, "block" denies it. Can be overridden with the
    # GITGUARDIAN_AI_HOOK_FAILURE_POLICY environment variable.
    ai_hook_failure_policy: str = field(
        default="allow",
        metadata={"validate": validate.OneOf(["allow", "block"])},
    )

    def add_ignored_match(self, secret: IgnoredMatch) -> None:
        """
        Add secret to ignored_matches.
        """
        for match in self.ignored_matches:
            if match.match == secret.match:
                # take the opportunity to name the ignored match
                if not match.name:
                    match.name = secret.name
                return
        self.ignored_matches.append(secret)

    def dump_for_monitoring(self) -> str:
        return json.dumps(
            {
                "show_secrets": self.show_secrets,
                "ignored_detectors_count": len(self.ignored_detectors),
                "ignored_matches_count": len(self.ignored_matches),
                "ignored_paths_count": len(self.ignored_paths),
                "ignore_known_secrets": self.ignore_known_secrets,
                "with_incident_details": self.with_incident_details,
                "has_prereceive_remediation_message": bool(
                    self.prereceive_remediation_message
                ),
                "all_secrets": self.all_secrets,
                "source_uuid": (
                    str(self.source_uuid) if self.source_uuid is not None else None
                ),
                "fail_on_server_error": self.fail_on_server_error,
                "filename_only": self.filename_only,
                "ai_hook_failure_policy": self.ai_hook_failure_policy,
            }
        )


@marshmallow_dataclass.dataclass
class UserConfig(FilteredConfig):
    """
    Holds all ggshield settings defined by the user in the .gitguardian.yaml files
    (local and global).
    """

    instance: Optional[str] = None
    exit_zero: bool = False
    verbose: bool = False
    insecure: bool = False
    max_commits_for_hook: int = 50
    # How long to wait for the GitGuardian API to answer, in seconds. Can be
    # overridden with the GITGUARDIAN_API_TIMEOUT environment variable.
    api_timeout: int = DEFAULT_API_TIMEOUT
    secret: SecretConfig = field(default_factory=SecretConfig)
    debug: bool = False
    # Registration by `machine setup` and the hostname on hook scans. Can also be
    # turned off with the GGSHIELD_NO_ENDPOINT_REGISTRATION environment variable.
    endpoint_registration: bool = True
    # Whether to check for a newer ggshield release after a command finishes.
    # The --check-for-updates/--no-check-for-updates options override this.
    check_for_updates: bool = True

    # If we hit any deprecated syntax when loading a configuration file, we do not
    # display them directly, otherwise the messages would also be shown when running
    # `ggshield config migrate`, which would be odd.
    # Instead, we store them in this list and a result_callback() function displays
    # them when we quit. When `config migrate` runs, it clears this list, so nothing
    # gets displayed.
    deprecation_messages: List[str] = field(default_factory=list)

    # Keys of the local config that `load(trust_local_config=False)` dropped
    ignored_local_keys: List[str] = field(default_factory=list)

    def save(self, config_path: Path) -> None:
        """
        Save config to config_path
        """
        dct = self.to_config_dict()
        save_yaml_dict(dct, config_path)

    def to_config_dict(self) -> Dict[str, Any]:
        dct = self.to_dict()
        default_dct = UserConfig.from_dict({}).to_dict()

        dct = remove_common_dict_items(dct, default_dct)

        dct["version"] = CURRENT_CONFIG_VERSION

        return dct

    @classmethod
    def load(
        cls, config_path: Optional[Path] = None, *, trust_local_config: bool = True
    ) -> Tuple["UserConfig", Path]:
        """
        Load the various user configs files to create a UserConfig object:
        - global user configuration file (in the home)
        - local user configuration file (in the repository). Unless
          `trust_local_config`, its settings that choose where data goes are dropped.

        Returns a UserConfig instance, and the path where updates should be saved
        """
        deprecation_messages: List[str] = []
        if config_path:
            logger.debug("Loading custom config from %s", config_path)
            dct = _load_config_dict(config_path, deprecation_messages)
            user_config = UserConfig.from_config_dict(dct)
            user_config.deprecation_messages = deprecation_messages
            return user_config, config_path

        user_config_dict: Dict[str, Any] = {}
        global_config_path = find_global_config_path()
        if global_config_path:
            dct = _load_config_dict(global_config_path, deprecation_messages)
            update_dict_from_other(user_config_dict, dct)
            logger.debug("Loaded global config from %s", global_config_path)
        else:
            logger.debug("No global config")

        ignored_local_keys: List[str] = []
        local_config_path = find_local_config_path()
        if local_config_path:
            dct = _load_config_dict(local_config_path, deprecation_messages)
            if not trust_local_config:
                ignored_local_keys = [k for k in _UNTRUSTED_LOCAL_KEYS if k in dct]
                for key in ignored_local_keys:
                    del dct[key]
            update_dict_from_other(user_config_dict, dct)
            config_path = local_config_path
            logger.debug("Loaded local config from %s", local_config_path)
        else:
            logger.debug("No local config")

        user_config = UserConfig.from_config_dict(user_config_dict)
        user_config.deprecation_messages = deprecation_messages
        user_config.ignored_local_keys = ignored_local_keys

        if config_path is None:
            config_path = Path(DEFAULT_LOCAL_CONFIG_PATH)
        return user_config, config_path

    @staticmethod
    def from_config_dict(data: Dict[str, Any]) -> "UserConfig":
        """Create a UserConfig instance. In case of error, format it and raise
        ParseError."""
        try:
            return UserConfig.from_dict(data)
        except ValidationError as exc:
            message = format_validation_error(exc)
            raise ParseError(message) from exc


UserConfig.SCHEMA = marshmallow_dataclass.class_schema(UserConfig)(
    exclude=("deprecation_messages", "ignored_local_keys")
)


# A cloned repository can hold a local config: these keys would let it choose where
# the user's key and data go.
_UNTRUSTED_LOCAL_KEYS = ("instance", "insecure")


def _load_config_dict(
    config_path: Path, deprecation_messages: List[str]
) -> Dict[str, Any]:
    """
    Load configuration from `config_path` as a dict.
    Appends any deprecation message regarding this file to `deprecation_messages`.
    """
    try:
        # load_yaml_dict() returns None if `config_path` does not exist. When this
        # happens, initialize the config dict to an empty configuration file,
        # but set the version to the latest version so that we don't get deprecation
        # messages.
        dct = load_yaml_dict(config_path) or {"version": CURRENT_CONFIG_VERSION}
    except ValueError as exc:
        raise ParseError(str(exc)) from exc

    dash_keys = replace_dash_in_keys(dct)

    config_version = dct.pop("version", None)
    if config_version is None:
        ui.display_warning(
            f"{config_path} does not delare a `version` value. "
            "Add `version: 2` to your config to prevent ggshield "
            "from falling back to the legacy config format."
        )
        config_version = 1
    if config_version == 2:
        if dash_keys:
            _warn_about_dash_keys(config_path, dash_keys)
        _fix_ignore_known_secrets(dct)
        _fix_allow_self_signed(dct, config_path)
    elif config_version == 1:
        deprecation_messages.append(
            f"{config_path} uses a deprecated configuration file format."
            f" Run `ggshield --config-path {config_path} config migrate` to migrate it to the latest version."
        )
        dct = convert_v1_config_dict(dct, deprecation_messages)
    else:
        raise UnexpectedError(f"Don't know how to load config version {config_version}")
    return dct


def _fix_ignore_known_secrets(data: Dict[str, Any]) -> None:
    """Fix a mistake done when implementing ignore-known-secrets: since this is a secret
    specific key, it should have been stored in the "secret" mapping, not in the root
    one"""

    value = data.pop(_IGNORE_KNOWN_SECRETS_KEY, None)
    if value is None:
        # No key to fix
        return

    secret_dct = data.setdefault("secret", {})
    if _IGNORE_KNOWN_SECRETS_KEY in secret_dct:
        # Do not override if it's already there
        return
    secret_dct[_IGNORE_KNOWN_SECRETS_KEY] = value


def _fix_allow_self_signed(data: Dict[str, Any], config_path: Path) -> None:
    """Convert allow_self_signed to insecure and display a deprecation warning."""
    if insecure := data.pop("allow_self_signed", None):
        ui.display_warning(
            f"{config_path}: The 'allow_self_signed' option is deprecated. "
            "Use 'insecure: true' instead."
        )
        data["insecure"] = insecure


def _warn_about_dash_keys(config_path: Path, dash_keys: Set[str]) -> None:
    for old_key in sorted(dash_keys):
        new_key = old_key.replace("-", "_")
        ui.display_warning(
            f"{config_path}: Config key {old_key} is deprecated, use {new_key} instead."
        )
