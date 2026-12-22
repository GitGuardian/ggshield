"""One contract test: a folder with a test.yaml, turned into a pytest item."""

from __future__ import annotations

import itertools
import os
from collections import Counter
from pathlib import Path
from typing import List, Optional, Tuple

import pytest

from . import api_calls, docker, expected, runner, scrub, spec
from .environment import check_rust_bin, ggshield_command
from .expected_files import BinaryFileWritten
from .mock_server import (
    MockServer,
    RecordMockServer,
    ReplayMockServer,
)
from .sandbox import make_root, restrict_to_user


# This worker's folder holding the sandboxes, without --per-case-setup
_SHARED_PARENT = pytest.StashKey[Path]()
_sandbox_numbers = itertools.count()


class ContractFailure(Exception):
    def __init__(self, sections: List[str]):
        super().__init__("\n\n".join(sections))
        self.sections = sections


class ContractFile(pytest.File):
    """A test.yaml file: one contract test, named after its folder."""

    def collect(self):
        yield ContractCase.from_parent(self, name=self.path.parent.name)


class ContractCase(pytest.Item):
    # Set once the test's temporary folder exists, shown on failure
    sandbox_root: Optional[Path] = None

    @property
    def folder(self) -> Path:
        return self.path.parent

    @property
    def api_calls_path(self) -> Path:
        return self.folder / "api_calls.yaml"

    @property
    def per_case_setup(self) -> bool:
        return self.config.getoption("--per-case-setup")

    def runtest(self) -> None:
        test_spec, ggshield = self._prepare()
        if self.config.getoption("--record-api") and test_spec.record_api:
            self._record_api_calls(test_spec, ggshield)
        outputs = self._replay(test_spec, ggshield)
        if self.config.getoption("--record"):
            expected.record(self.folder / "expected", outputs)
        elif failures := expected.compare(self.folder / "expected", outputs):
            raise ContractFailure(failures)

    def repr_failure(self, excinfo, style=None):
        if isinstance(excinfo.value, ContractFailure):
            header = f"Contract test failed: {self.folder}\n"
            if self.sandbox_root is not None:
                header += f"Sandbox kept at: {self.sandbox_root}\n"
            return header + "\n" + "\n\n".join(excinfo.value.sections)
        return super().repr_failure(excinfo, style=style)

    def reportinfo(self):
        return self.path, None, f"contract: {self.folder.name}"

    def _prepare(self) -> Tuple[spec.Spec, List[str]]:
        """The test's spec and the ggshield command to run, or skip / fail."""
        impl: Optional[str] = self.config.getoption("--impl")
        if impl is None:
            pytest.skip("contract tests need --impl=python or --impl=rust")
        rust_bin: str = self.config.getoption("--rust-bin")
        if impl == "rust" and (error := check_rust_bin(rust_bin)):
            pytest.fail(error, pytrace=False)
        try:
            test_spec = spec.load(self.path)
        except spec.SpecError as error:
            pytest.fail(str(error), pytrace=False)
        if os.name == "nt" and test_spec.skip_on_windows:
            pytest.skip(test_spec.skip_on_windows)
        if os.name != "nt" and test_spec.only_on_windows:
            pytest.skip(test_spec.only_on_windows)
        if test_spec.requires_docker:
            _, reason = docker.daemon()
            if reason is not None:
                pytest.skip(f"needs Docker: {reason}")
        if os.name != "nt" and os.geteuid() == 0 and test_spec.changes_permissions():
            pytest.skip("setup restricts permissions, which root ignores")
        return test_spec, ggshield_command(impl, rust_bin)

    def _record_api_calls(self, test_spec: spec.Spec, ggshield: List[str]) -> None:
        """--record-api, pass 1: real API, real values, so chained calls work.
        The calls are scrubbed when saved; the output of this run is not kept."""
        recorder = self._recording_server()
        self._run(test_spec, ggshield, recorder)
        if recorder.errors:
            raise ContractFailure(
                ["--record-api: requests sent to the mock are wrong, nothing saved:"]
                + recorder.errors
            )
        if recorder.failed:
            # Saving would drop the calls that failed, or delete api_calls.yaml.
            # ggshield retries, so the same failure is grouped with its count.
            counts = Counter(recorder.failed)
            raise ContractFailure(
                ["--record-api: requests to the real API failed, nothing saved:"]
                + [
                    failure if count == 1 else f"{failure} ({count} times)"
                    for failure, count in counts.items()
                ]
            )
        if unreviewed := scrub.unreviewed_paths(recorder.recorded):
            # Their answers would be saved unscrubbed, real values included
            raise ContractFailure(
                [
                    "--record-api: no entry in scrub.yaml for these paths, nothing"
                    " saved. Add one under response_json ({} if the answer holds"
                    " nothing to replace):"
                ]
                + unreviewed
            )
        if not recorder.recorded:
            # No API call: no api_calls.yaml
            self.api_calls_path.unlink(missing_ok=True)
            return
        # Requests were already normalized by the mock (placeholders). Scrubbing
        # replaces real values in responses, then in requests that sent them back.
        api_calls.save(self.api_calls_path, scrub.scrub(recorder.recorded))

    def _recording_server(self) -> RecordMockServer:
        api_key = os.environ.get("GITGUARDIAN_API_KEY")
        if not api_key:
            pytest.fail(
                "--record-api needs your API key in GITGUARDIAN_API_KEY",
                pytrace=False,
            )
        return RecordMockServer(
            os.environ.get("GITGUARDIAN_API_URL", "https://api.gitguardian.com"),
            api_key,
            self.per_case_setup,
        )

    def _replay(self, test_spec: spec.Spec, ggshield: List[str]) -> expected.Outputs:
        """Run against api_calls.yaml. After --record-api this is pass 2, against
        the scrubbed calls: expected/ then matches api_calls.yaml by
        construction and never sees a real value."""
        # Started even without api_calls.yaml: every API URL points at it, so an
        # unexpected call is reported by name instead of hitting a closed port
        # (retried with backoff, then a ggshield connection error). It also
        # gives {{mock_url}} a value for commands that print the instance URL.
        mock = ReplayMockServer(
            api_calls.load(self.api_calls_path), self.per_case_setup
        )
        outputs = self._run(test_spec, ggshield, mock)
        api_errors = mock.errors + mock.unused()
        if api_errors:
            # Never record output produced against the wrong API answers
            raise ContractFailure(
                ["API calls do not match api_calls.yaml:"]
                + api_errors
                + [f"Command output:\n{outputs.stdout}{outputs.stderr}"]
            )
        return outputs

    def _run(
        self, test_spec: spec.Spec, ggshield: List[str], server: MockServer
    ) -> expected.Outputs:
        """Run the command once, in a fresh sandbox, against `server`."""
        # Kept after the run (pytest rotates old runs), so a failure can be
        # inspected: see repr_failure.
        self.sandbox_root = self._make_sandbox_root()
        try:
            return runner.run(
                test_spec,
                self.folder,
                ggshield,
                server,
                self.sandbox_root,
                inherits_access=not self.per_case_setup,
            )
        except (runner.SetupError, BinaryFileWritten, docker.ImageError) as error:
            raise ContractFailure([str(error)])  # shows the sandbox path

    def _make_sandbox_root(self) -> Path:
        # pytest's own temporary folders (what the tmp_path fixture uses): kept
        # after the run, old runs removed by pytest. Custom items get no fixtures,
        # hence the config attribute.
        factory = self.config._tmp_path_factory  # type: ignore[attr-defined]
        name = f"{self.folder.parent.name}-{self.folder.name}"
        if self.per_case_setup:
            return factory.mktemp(name)
        # One restricted folder per worker: on Windows, restricting each test's
        # folder runs three processes (whoami, icacls twice)
        parent = self.config.stash.get(_SHARED_PARENT, None)
        if parent is None:
            parent = factory.mktemp("sandboxes")
            if os.name == "nt":
                restrict_to_user(parent)
            self.config.stash[_SHARED_PARENT] = parent
        return make_root(parent, f"{name}-{next(_sandbox_numbers)}")
