"""Tests of the machine identity placeholders (no ggshield command involved)."""

import os
from pathlib import Path

import pytest

from .. import machine_identity
from ..placeholders import Placeholders


@pytest.fixture
def no_hardware_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(machine_identity, "hardware_machine_id", lambda: None)


def test_machine_id_is_seeded_without_hardware_id(
    tmp_path: Path, no_hardware_id: None
) -> None:
    """
    GIVEN a machine without a hardware id
    WHEN the sandbox is seeded
    THEN ~/.ggshield/machine_id holds the fixed id, not group or world writable,
    and {{machine_id}} stands for it
    """
    machine_identity.seed_machine_id(tmp_path)

    path = tmp_path / ".ggshield" / "machine_id"
    assert path.read_text() == machine_identity.FALLBACK_MACHINE_ID + "\n"
    if os.name == "posix":
        assert path.stat().st_mode & 0o022 == 0
    placeholders = machine_identity.placeholders()
    assert placeholders["machine_id"] == machine_identity.FALLBACK_MACHINE_ID


def test_machine_id_is_seeded_with_hardware_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    GIVEN a machine with a hardware id
    WHEN the sandbox is seeded
    THEN ~/.ggshield/machine_id still holds the fixed id, for a command that
    fails to read the hardware one, and both ids show as {{machine_id}}
    """
    monkeypatch.setattr(machine_identity, "hardware_machine_id", lambda: "hw-id")

    machine_identity.seed_machine_id(tmp_path)

    path = tmp_path / ".ggshield" / "machine_id"
    assert path.read_text() == machine_identity.FALLBACK_MACHINE_ID + "\n"
    assert machine_identity.placeholders()["machine_id"] == "hw-id"
    assert machine_identity.machine_id_aliases() == [
        machine_identity.FALLBACK_MACHINE_ID
    ]


def test_fallback_id_collapses_to_machine_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    GIVEN a machine with a hardware id
    WHEN the command sends the hardware id or the fixed one
    THEN both are collapsed into {{machine_id}}, which expands to the hardware id
    """
    monkeypatch.setattr(machine_identity, "hardware_machine_id", lambda: "hw-id")
    placeholders = Placeholders(
        machine_identity.placeholders(),
        aliases={"machine_id": machine_identity.machine_id_aliases()},
    ).with_value("command_id", "cmd")

    assert placeholders.collapse("hw-id") == "{{machine_id}}"
    assert (
        placeholders.collapse(machine_identity.FALLBACK_MACHINE_ID) == "{{machine_id}}"
    )
    assert placeholders.expand("{{machine_id}}") == "hw-id"


@pytest.mark.parametrize("name", ["localhost", "unknown"])
def test_common_hostname_is_not_a_placeholder(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A hostname such as `localhost` would also replace the host of the mock
    URL and of the web login's redirect: it is left as is."""
    monkeypatch.setattr(machine_identity, "hostname", lambda: name)

    assert "hostname" not in machine_identity.placeholders()
