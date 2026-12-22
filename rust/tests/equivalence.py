"""Equivalence harness: ggshield-hook vs the Python ai-hook.

Runs both implementations against the same payloads, the same
`.gitguardian.yaml`, and the same localhost mock API, then compares stdout AND
the request body each one POSTed. Nothing is ever sent to the real GitGuardian
API.

The comparison is semantic, not byte-for-byte: JSON is compared as data, so key
order and separator style are free to differ, but every *value* must match --
including warning and `systemMessage` prose, which is user-facing. The one
deliberate exception is a content-derived sha256 document identifier, which both
sides must produce but whose value is allowed to differ (see `same_request`).

  python3 tests/equivalence.py            # equivalence only
  python3 tests/equivalence.py --bench N  # also time both, N iterations/side
  python3 tests/equivalence.py --list     # the group IDs
  python3 tests/equivalence.py --shard 0/3 --report r0.json  # one runner's share
  python3 tests/equivalence.py --aggregate r0.json r1.json r2.json  # the verdict

Shards run on separate hosts: the groups write fixed /tmp paths.

Sixteen matrices:
  agents   6 assistants x their own payload shapes x {clean, secret}
  config   .gitguardian.yaml cases: discovery, precedence, and every key that
           changes the verdict or the request
  range    ranged reads: the lines an agent reads are the lines that
           reach the API, LF and CRLF, plus the agents that have no range
  content  what a file's *bytes* do: byte-order marks, a NUL byte, a legacy
           code page, and a file too large to scan at all
  mention  relative and absolute `@`-mentions, resolved against the event cwd
  batch    a prompt mentioning more files than fit in one scan
  cache    the clean-verdict cache: what gets remembered, what does
           not, and that both implementations share one cache file
  dotenv   a `.env` naming GITGUARDIAN_* settings: the instance and token both
           implementations resolve from it
  exclude  the default ignored-path wildcards: which files a vendored *name*
           may and may not swallow
  context  the agent marker and event context headers, and the setup warm-up
           that sends no scan at all
  verify   `machine doctor --verify`: which scans may write the receipt, and
           that both sides write the same one
  probe    `machine doctor --probe`: no replay, no cache, no marker, each step
           reported, and every agent's probe event scanned by the native hook
  status   the per-agent status `machine doctor` reads: one format, whichever
           side wrote it
  extra    fail-open, and the unrecognized-agent case
  on_error `secret.ai_hook_failure_policy` x {allow, block}: a missing token
           and an unreachable API for every agent, an unrecognized agent, and
           the environment variable overriding the file
  kiro     Kiro, which the Rust hook serves alone: asserted against its
           output contract instead of diffed, there being no Python side
  junie    Junie CLI, likewise Rust-only: Claude Code's verdict schema, its
           own `project_path`, and a PostToolUse output replaced when Junie
           can withhold it

Every payload fixture is copied from tests/unit/verticals/ai/test_hooks.py, so
the shapes are the ones ggshield's own tests consider realistic.

Both sides get a *fresh* cache dir per run, otherwise the payload debounce
answers a repeated payload from what the previous run left behind (silently in
Python, by replaying the stored verdict in Rust) and the comparison is
meaningless.
"""

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
# The venv lives in the main checkout; PYTHONPATH below points the interpreter
# at *this* worktree's sources so we compare against the same commit the Rust
# port was written from.
PYTHON = Path(
    os.environ.get(
        "GGSHIELD_VENV_PYTHON",
        Path.home() / "ggworkspace" / "ggshield" / ".venv" / "bin" / "python",
    )
)
# Which ggshield sources the Python side imports. This worktree by default;
# override it to compare against a tree that carries a Python PR this port
# depends on, which is the only way to tell "the Rust port is wrong" apart from
# "the Python PR has not merged yet".
PY_SOURCES = Path(os.environ.get("GGSHIELD_PYTHON_SOURCES", REPO))
# The dispatcher, named `ggshield`: it answers `secret scan ai-hook` natively and
# execs `ggshield-py` for anything else, so RS_CMD carries that exact argv.
# GGSHIELD_RUST_BIN points at another build of it, such as the CI artifact.
RUST = Path(
    os.environ.get("GGSHIELD_RUST_BIN") or ROOT / "target" / "release" / "ggshield"
)

PY_CMD = [str(PYTHON), "-m", "ggshield", "secret", "scan", "ai-hook"]
RS_CMD = [str(RUST), "secret", "scan", "ai-hook"]
# The shipped PyInstaller bundle, if this machine has one installed. It is the
# real baseline: a source checkout and a frozen binary do not start alike.
FROZEN = Path("/usr/local/bin/ggshield")
FROZEN_CMD = [str(FROZEN), "secret", "scan", "ai-hook"]

# Fabricated credentials, shaped like AWS keys. Must match mock_api.py.
CLIENT_ID = "AKIA4SVQEXAMPLE01"
CLIENT_SECRET = "bB0mVX8s2example5zRq7Nn1LxKp9Wc3TyUvGh4Jd"
READ_FILE = "/tmp/ggshield-hook-equivalence-creds.env"
# A multi-line fixture, for the ranged-read matrix.
RANGE_FILE = "/tmp/ggshield-hook-equivalence-range.txt"
# Byte-identical to READ_FILE, under a different name: proves the filename
# is part of the verdict cache key.
COPY_FILE = "/tmp/ggshield-hook-equivalence-creds-copy.env"
# The file the encoding/size matrix rewrites for each of its cases. Its directory
# is also the `cwd` the @-mention cases resolve against, so a relative mention
# and an absolute file_path must land on this same path.
CONTENT_DIR = "/tmp"
CONTENT_NAME = "ggshield-hook-equivalence-content.env"
CONTENT_FILE = f"{CONTENT_DIR}/{CONTENT_NAME}"

# The exclusion matrix's two checkouts: one that itself sits under a `vendor/`
# directory, one whose path names nothing the default wildcards mention. Fixed
# absolute paths, so both sides see the identical identifier -- which the
# reported prose is built from.
EXCL_ROOT = Path("/tmp/ggshield-hook-equivalence-exclusions")
EXCL_VENDORED = EXCL_ROOT / "vendor" / "proj"
EXCL_PLAIN = EXCL_ROOT / "proj"
# `\` is a separator on Windows, not a filename character, so this fixture
# cannot even be created there.
BACKSLASH_NAME = r"node_modules\pkg\x.py"
POSIX_ONLY = os.name != "nt"


def agent_bases():
    """The envelope each agent wraps its events in.

    These matter because `_detect_agent` keys off them, and nothing else.
    """
    claude = {
        "session_id": "69cc6a03-7034-4c49-8cf9-3805c292a15c",
        "transcript_path": "/home/user1/.claude/projects/foo/3b7ae0c5.jsonl",
        "cwd": "/home/user1/foo",
    }
    codex = {
        "session_id": "273ad859-3608-4799-9971-fa15ecb1a65c",
        "transcript_path": "/home/user/.codex/sessions/2026/04/30/session.jsonl",
        "cwd": "/home/user/project",
        "turn_id": "turn_123",
        "model": "gpt-5.4",
    }
    # Copilot sends no marker of its own: only the four default fields.
    copilot = {
        "timestamp": "2026-02-26T11:28:53.112Z",
        "session_id": "69cc6a03-7034-4c49-8cf9-3805c292a15c",
        "cwd": "/home/user1/foo",
    }
    vscode = {
        "timestamp": "2026-02-26T11:28:53.112Z",
        "session_id": "69cc6a03-7034-4c49-8cf9-3805c292a15c",
        "transcript_path": (
            "/home/user1/.config/Code/User/workspaceStorage/"
            "abc123/GitHub.copilot-chat/transcripts/69cc6a03.jsonl"
        ),
        "cwd": "/home/user1/foo",
    }
    cursor = {
        "conversation_id": "75fed8a8-2078-4e49-80d2-776b20d441c3",
        "generation_id": "1501ede6-b8ac-43f4-9943-0e218610c5c6",
        "model": "default",
        "cursor_version": "2.5.25",
        "workspace_roots": ["/home/user1/foo"],
        "transcript_path": (
            "/home/user1/.cursor/projects/foo/agent-transcripts/75fed8a8/75fed8a8.jsonl"
        ),
    }
    # Vibe is detected from its event names alone. The "claude" in the path is
    # deliberate: it makes registry order (Vibe before Claude) observable.
    vibe = {
        "session_id": "session-123",
        "parent_session_id": None,
        "transcript_path": "/home/claude/.vibe/logs/session-123.jsonl",
        "cwd": "/home/user1/foo",
    }
    return {
        "claude": claude,
        "codex": codex,
        "copilot": copilot,
        "cursor": cursor,
        "vibe": vibe,
        "vscode": vscode,
    }


def agent_payloads():
    """6 agents x 6 payload shapes, each in that agent's own dialect.

    Vibe differs: no prompt event, plus four shapes of its own.

    Shapes are copied from tests/unit/verticals/ai/test_hooks.py.
    """
    bases = agent_bases()
    claude, codex = bases["claude"], bases["codex"]
    copilot, cursor, vscode = bases["copilot"], bases["cursor"], bases["vscode"]
    vibe = bases["vibe"]

    command = (
        f"aws configure set aws_access_key_id {CLIENT_ID} --secret {CLIENT_SECRET}"
    )
    prompt = f"deploy with key {CLIENT_ID} please"

    def shapes(
        base,
        *,
        prompt_event,
        pre,
        post,
        bash,
        read,
        output_key,
        output_value,
        read_key="file_path",
    ):
        built = {
            "user_prompt": {**base, "hook_event_name": prompt_event, "prompt": prompt},
            "pre_bash": {
                **base,
                "hook_event_name": pre,
                "tool_name": bash,
                "tool_input": {"command": command},
            },
            "pre_read": {
                **base,
                "hook_event_name": pre,
                "tool_name": read,
                "tool_input": {read_key: READ_FILE},
            },
            "pre_other": {
                **base,
                "hook_event_name": pre,
                "tool_name": "WebFetch",
                "tool_input": {"url": "https://example.com", "token": CLIENT_ID},
            },
            "post_bash": {
                **base,
                "hook_event_name": post,
                "tool_name": bash,
                "tool_input": {"command": "printenv"},
                output_key: output_value,
            },
            # Regression: a heredoc is parsed as a file read whose
            # "path" is the entire command, which used to make Path.is_file()
            # raise ENAMETOOLONG and abandon the scan. The secret is in the
            # command, so this must still block.
            "pre_heredoc": {
                **base,
                "hook_event_name": pre,
                "tool_name": bash,
                "tool_input": {
                    "command": f"cat > /tmp/out.env <<'EOF'\nAWS_KEY={CLIENT_ID}\nEOF",
                },
            },
        }
        # Vibe hooks tools only: no prompt event, so there is no shape to send.
        if prompt_event is None:
            del built["user_prompt"]
        return built

    return {
        "claude": {
            **shapes(
                claude,
                prompt_event="UserPromptSubmit",
                pre="PreToolUse",
                post="PostToolUse",
                bash="Bash",
                read="Read",
                output_key="tool_response",
                output_value={"stdout": CLIENT_ID, "stderr": "", "interrupted": False},
            ),
            # The model only gets "updated successfully" for an Edit, so both
            # sides redact the stored output instead of blocking.
            "post_edit": {
                **claude,
                "hook_event_name": "PostToolUse",
                "tool_name": "Edit",
                "tool_input": {"file_path": "/repo/creds.py", "old_string": "a"},
                "tool_response": {
                    "filePath": "/repo/creds.py",
                    "originalFile": f"KEY = '{CLIENT_ID}'\na = 1\n",
                    "structuredPatch": [
                        {"lines": [f" KEY = '{CLIENT_ID}'", "-a = 1", "+b = 1"]}
                    ],
                },
            },
        },
        "codex": {
            **shapes(
                codex,
                prompt_event="UserPromptSubmit",
                pre="PreToolUse",
                post="PostToolUse",
                bash="Bash",
                read="Read",
                output_key="tool_output",
                output_value={"output": CLIENT_ID, "exit_code": 0},
            ),
            # Codex 0.170 hands the hook the status line the model gets, so a
            # secret in the patched file is not scanned again after the edit.
            "post_edit": {
                **codex,
                "hook_event_name": "PostToolUse",
                "tool_name": "apply_patch",
                "tool_input": {
                    "command": "*** Begin Patch\n*** Update File: /repo/creds.py\n"
                    f"@@\n KEY = '{CLIENT_ID}'\n-a = 1\n+b = 1\n*** End Patch"
                },
                "tool_response": "Exit code: 0\nOutput:\nSuccess. Updated the following files:\nM /repo/creds.py\n",
            },
        },
        "copilot": {
            **shapes(
                copilot,
                prompt_event="userPromptSubmitted",
                pre="PreToolUse",
                post="PostToolUse",
                bash="bash",
                read="view",
                output_key="tool_result",
                output_value={"output": CLIENT_ID},
            ),
            # Copilot CLI 1.0.104: the status line the model gets, as for Codex.
            "post_edit": {
                **copilot,
                "hook_event_name": "PostToolUse",
                "tool_name": "Edit",
                "tool_input": "*** Begin Patch\n*** Update File: creds.py\n"
                f"@@\n KEY = '{CLIENT_ID}'\n-a = 1\n+b = 1\n*** End Patch\n",
                "tool_result": {
                    "result_type": "success",
                    "text_result_for_llm": "Modified 1 file(s): /repo/creds.py",
                },
            },
        },
        "cursor": shapes(
            cursor,
            prompt_event="beforeSubmitPrompt",
            pre="preToolUse",
            post="postToolUse",
            bash="Shell",
            read="Read",
            output_key="tool_output",
            # Cursor sends the tool output as an already-serialised string.
            output_value=json.dumps({"output": CLIENT_ID, "exitCode": 0}),
        ),
        "vibe": {
            **shapes(
                vibe,
                prompt_event=None,
                pre="pre_tool",
                post="post_tool",
                bash="bash",
                read="read_file",
                read_key="path",
                output_key="tool_output",
                output_value={"content": CLIENT_ID},
            ),
            # A failed tool call: Vibe nulls the structured output and leaves the
            # text the model sees in tool_output_text. Scanning the literal "null"
            # instead would miss this secret.
            "post_bash_failed": {
                **vibe,
                "hook_event_name": "post_tool",
                "tool_name": "bash",
                "tool_input": {"command": "printenv"},
                "tool_status": "failure",
                "tool_output": None,
                "tool_output_text": f"AWS_SECRET_ACCESS_KEY={CLIENT_SECRET}",
                "tool_error": "failed",
            },
            # git_bash and powershell are Vibe's other two shells, so the `cat`
            # must be parsed as a file read.
            "pre_git_bash_cat": {
                **vibe,
                "hook_event_name": "pre_tool",
                "tool_name": "git_bash",
                "tool_input": {"command": f"cat {READ_FILE}"},
            },
            "pre_powershell_cat": {
                **vibe,
                "hook_event_name": "pre_tool",
                "tool_name": "powershell",
                "tool_input": {"command": f"Get-Content {READ_FILE}"},
            },
            # post_agent is recognised as Vibe but maps to no event type, so it
            # must parse and pass through rather than being refused.
            "post_agent": {**vibe, "hook_event_name": "post_agent"},
            # Vibe 2.25.1: the edit output is metadata, as for Codex.
            "post_edit": {
                **vibe,
                "hook_event_name": "post_tool",
                "tool_name": "file_system.search_replace",
                "tool_input": {
                    "content": [
                        {"new_str": "b = 1", "old_str": f"KEY = '{CLIENT_ID}'\na = 1"}
                    ],
                    "file_path": "./creds.py",
                },
                "tool_status": "success",
                "tool_output": {"file": "/repo/creds.py", "lines_changed": 1},
                "tool_output_text": "file: /repo/creds.py\nlines_changed: 1",
                "tool_error": None,
            },
        },
        # The Copilot desktop app: PascalCase events, and a `tool_use_id` on
        # tool events that an exact key set once refused.
        "copilot_desktop": {
            shape: (
                payload
                if shape == "user_prompt"
                else {**payload, "tool_use_id": "toolu_01"}
            )
            for shape, payload in shapes(
                copilot,
                prompt_event="UserPromptSubmit",
                pre="PreToolUse",
                post="PostToolUse",
                bash="bash",
                read="view",
                output_key="tool_result",
                output_value={"output": CLIENT_ID},
            ).items()
        },
        "vscode": shapes(
            vscode,
            prompt_event="UserPromptSubmit",
            pre="PreToolUse",
            post="PostToolUse",
            bash="run_in_terminal",
            read="read_file",
            output_key="tool_response",
            output_value={"output": CLIENT_ID},
        ),
    }


def config_cases(ignore_sha):
    """`.gitguardian.yaml` cases: (name, local yaml, global yaml, expected).

    `None` for a yaml means "do not write this file at all". `expected` is the
    verdict the config should produce for the `pre_read` payload against a mock
    returning one known "AWS Keys" secret — asserted so the matrix cannot pass
    vacuously. Two implementations that both fail to read the config would
    agree with each other on every line and prove nothing.
    """
    return [
        ("no_config", None, None, "block"),
        ("minimal", "version: 2\n", None, "block"),
        # The secret is ignored by its literal value -> must not block.
        (
            "ignored_match_by_value",
            f"version: 2\nsecret:\n  ignored_matches:\n  - match: {CLIENT_ID}\n    name: fp\n",
            None,
            "allow",
        ),
        # ...and by the ignore sha of the whole policy break.
        (
            "ignored_match_by_sha",
            f"version: 2\nsecret:\n  ignored_matches:\n  - match: {ignore_sha}\n    name: fp\n",
            None,
            "allow",
        ),
        # A non-matching ignore entry must leave the block intact.
        (
            "ignored_match_irrelevant",
            "version: 2\nsecret:\n  ignored_matches:\n  - match: something-else\n    name: fp\n",
            None,
            "block",
        ),
        (
            "ignored_detector",
            "version: 2\nsecret:\n  ignored_detectors:\n  - AWS Keys\n",
            None,
            "allow",
        ),
        # secret.ignored_paths covers the file the READ names: never read, never
        # sent, allowed -- as it already is for every other `secret scan`.
        (
            "ignored_path_matches",
            "version: 2\nsecret:\n  ignored_paths:\n  - '**/*.env'\n",
            None,
            "allow",
        ),
        # A glob that does not cover it must leave the block intact: an exclusion
        # must not widen past what was written.
        (
            "ignored_path_irrelevant",
            "version: 2\nsecret:\n  ignored_paths:\n  - 'src/**'\n",
            None,
            "block",
        ),
        # A directory glob, the shape an agent writes for a fixtures dir.
        (
            "ignored_path_directory_glob",
            "version: 2\nsecret:\n  ignored_paths:\n  - 'tmp/**'\n",
            None,
            "allow",
        ),
        # ...but the same glob with a leading slash does NOT match an absolute
        # path: `translate_user_pattern()` turns a leading "/" into "^", which
        # anchors at the start of the string, not at the filesystem root.
        (
            "ignored_path_rooted_glob_is_not_filesystem_absolute",
            "version: 2\nsecret:\n  ignored_paths:\n  - '/tmp/**'\n",
            None,
            "block",
        ),
        (
            "ignored_detector_other",
            "version: 2\nsecret:\n  ignored_detectors:\n  - Generic Password\n",
            None,
            "block",
        ),
        # source_uuid used to decline: it routed the scan to the
        # incident-creating endpoint. The hook now clears it on both sides, so
        # this must scan and block exactly like a config without it.
        (
            "source_uuid",
            "version: 2\nsecret:\n  source_uuid: 8b7e1f1a-0000-4000-8000-000000000000\n",
            None,
            "block",
        ),
        (
            "ignore_known_secrets",
            "version: 2\nsecret:\n  ignore_known_secrets: true\n",
            None,
            "allow",
        ),
        # all_secrets keeps ignored secrets, so the block comes back.
        (
            "all_secrets_overrides_ignore",
            "version: 2\nsecret:\n  all_secrets: true\n  ignored_matches:\n  - match: "
            f"{CLIENT_ID}\n    name: fp\n",
            None,
            "block",
        ),
        # Changes the filename in the POSTed request, not the verdict.
        (
            "filename_only",
            "version: 2\nsecret:\n  filename_only: true\n",
            None,
            "block",
        ),
        # Dash spelling, and the root-level ignore_known_secrets legacy key.
        (
            "dashed_keys",
            "version: 2\nsecret:\n  ignore-known-secrets: true\n",
            None,
            "allow",
        ),
        (
            "root_ignore_known_secrets",
            "version: 2\nignore_known_secrets: true\n",
            None,
            "allow",
        ),
        # Global only.
        (
            "global_only",
            None,
            f"version: 2\nsecret:\n  ignored_matches:\n  - match: {CLIENT_ID}\n    name: fp\n",
            "allow",
        ),
        # Both: ignore lists accumulate across files.
        (
            "global_and_local_merge",
            "version: 2\nsecret:\n  ignored_matches:\n  - match: nothing\n    name: x\n",
            f"version: 2\nsecret:\n  ignored_matches:\n  - match: {CLIENT_ID}\n    name: fp\n",
            "allow",
        ),
        # Scalars: the local file wins.
        (
            "local_scalar_wins_over_global",
            "version: 2\nsecret:\n  ignore_known_secrets: false\n",
            "version: 2\nsecret:\n  ignore_known_secrets: true\n",
            "block",
        ),
        # --- v1 (legacy) configs. Python converts them; it does not reject.
        # A versionless file IS v1, which is why declining on v1 would have
        # disabled scanning for a large share of real configs.
        (
            "v1_matches_ignore_dict",
            f"version: 1\nmatches-ignore:\n  - name: fp\n    match: {CLIENT_ID}\n",
            None,
            "allow",
        ),
        (
            "v1_matches_ignore_bare_string",
            f"version: 1\nmatches-ignore:\n  - {ignore_sha}\n",
            None,
            "allow",
        ),
        (
            "v1_versionless",
            f"matches-ignore:\n  - name: fp\n    match: {CLIENT_ID}\n",
            None,
            "allow",
        ),
        (
            "v1_dashed_banlisted_detectors",
            "version: 1\nbanlisted-detectors:\n  - AWS Keys\n",
            None,
            "allow",
        ),
        (
            "v1_irrelevant_ignore",
            "version: 1\nmatches-ignore:\n  - name: fp\n    match: something-else\n",
            None,
            "block",
        ),
        # v1 keys that only produce a deprecation message.
        (
            "v1_deprecated_keys",
            "version: 1\nall_policies: true\nignore_default_excludes: true\n",
            None,
            "block",
        ),
        # paths-ignore converts to secret.ignored_paths, which the hook honors.
        (
            "v1_paths_ignore",
            "version: 1\npaths-ignore:\n  - '**/*.env'\n",
            None,
            "allow",
        ),
        # A v1 global config merged with a v2 local one.
        (
            "v1_global_v2_local",
            "version: 2\nsecret:\n  ignored_matches:\n  - match: nothing\n    name: x\n",
            f"version: 1\nmatches-ignore:\n  - name: fp\n    match: {CLIENT_ID}\n",
            "allow",
        ),
        # Keys with no effect on this path must not change anything.
        (
            "irrelevant_keys",
            "version: 2\nverbose: true\nsecret:\n  show_secrets: true\n  "
            "prereceive_remediation_message: hello\n",
            None,
            "block",
        ),
        # insecure disables TLS certificate verification (session.verify=False in
        # core/client.py). It must SCAN, not decline: over the HTTP mock the flag
        # is a no-op on the wire, so both sides still block on the secret and the
        # stdout verdict is identical. The two mandatory warnings go to stderr,
        # which this harness does not diff. v1 `allow_self_signed` maps to it.
        (
            "insecure",
            "version: 2\ninsecure: true\n",
            None,
            "block",
        ),
        (
            "v1_allow_self_signed",
            "allow-self-signed: true\n",
            None,
            "block",
        ),
    ]


def read_range_cases():
    """Ranged reads. `(name, payload, lines, newline, verdict, window)`.

    A `Tool.READ` must scan the lines the agent is actually reading. Only those
    enter the model's context, and — the part that bites — a document over the
    API's 1 MiB limit is skipped client-side, so over-scanning a large file ends
    up scanning nothing at all and allowing the read.

    `window` is the 1-based inclusive slice of `lines` that must reach the API,
    stated outright rather than derived: one line of slack on each side of the
    requested range (see `line_slice`), because being one line out must never
    turn into content reaching the model unscanned. `None` means the whole file,
    and an empty list means nothing was sent at all.

    Every window case runs against an LF *and* a CRLF fixture. A CRLF file
    really does have "\\r" at the end of each line, so what we send must be a
    verbatim extract of it, not a normalised lookalike — that exact gap is what
    broke ranged reads on Windows.
    """
    # 60 lines, the fake credential on line 30.
    lines = [f"line {i}" for i in range(1, 61)]
    lines[29] = f"AWS_KEY={CLIENT_ID}"
    # Over the 1 MiB document limit, credential on line 3.
    big = ["x" * 100 for _ in range(13_000)]
    big[2] = f"AWS_KEY={CLIENT_ID}"

    bases = agent_bases()

    def read(agent, key, **tool_input):
        tool_name = {"vscode": "read_file", "copilot": "view"}.get(agent, "Read")
        return {
            **bases[agent],
            "hook_event_name": "preToolUse" if agent == "cursor" else "PreToolUse",
            "tool_name": tool_name,
            "tool_input": {key: RANGE_FILE, **tool_input},
        }

    cases = []
    for newline, tag in (("\n", "lf"), ("\r\n", "crlf")):
        cases += [
            # Claude Code: offset = first line, limit = number of lines.
            (
                f"claude_range_covers_the_secret_{tag}",
                read("claude", "file_path", offset=28, limit=5),
                lines,
                newline,
                "block",
                (27, 33),
            ),
            (
                f"claude_range_misses_the_secret_{tag}",
                read("claude", "file_path", offset=1, limit=5),
                lines,
                newline,
                "allow",
                (1, 6),
            ),
            # Open-ended: to the end of the file, not to some assumed cap.
            (
                f"claude_offset_only_reads_to_the_end_{tag}",
                read("claude", "file_path", offset=29),
                lines,
                newline,
                "block",
                (28, 60),
            ),
            # No offset means "from the first line", not "from nowhere".
            (
                f"claude_limit_only_starts_at_the_top_{tag}",
                read("claude", "file_path", limit=5),
                lines,
                newline,
                "allow",
                (1, 6),
            ),
            # Absent parameters mean everything: the previous behaviour.
            (
                f"claude_no_range_scans_the_whole_file_{tag}",
                read("claude", "file_path"),
                lines,
                newline,
                "block",
                None,
            ),
            # VS Code: startLine/endLine, 1-based and inclusive.
            (
                f"vscode_range_covers_the_secret_{tag}",
                read("vscode", "filePath", startLine=28, endLine=32),
                lines,
                newline,
                "block",
                (27, 33),
            ),
            (
                f"vscode_range_misses_the_secret_{tag}",
                read("vscode", "filePath", startLine=1, endLine=5),
                lines,
                newline,
                "allow",
                (1, 6),
            ),
        ]

    cases += [
        # Cursor's Read payload mimics Claude's and may well carry a range of
        # its own, but we have never seen one: reading Claude's key names here
        # would be a guess, and a wrong guess under-scans in silence.
        (
            "cursor_ignores_claude_style_range",
            read("cursor", "file_path", offset=1, limit=5),
            lines,
            "\n",
            "block",
            None,
        ),
        # Every Copilot CLI `view` payload we have carries only `path`.
        (
            "copilot_view_has_no_range",
            read("copilot", "path"),
            lines,
            "\n",
            "block",
            None,
        ),
        # Codex reads files by shelling out, and `cat` reads the whole file.
        (
            "codex_cat_has_no_range",
            {
                **bases["codex"],
                "hook_event_name": "PreToolUse",
                "tool_name": "shell",
                "tool_input": {"command": f"cat {RANGE_FILE}"},
            },
            lines,
            "\n",
            "block",
            None,
        ),
        # The headline case. Whole file: over the document limit, so it is
        # skipped outright — allowed, with nothing sent to the API at all.
        (
            "oversized_file_read_whole_is_never_scanned",
            read("claude", "file_path"),
            big,
            "\n",
            "allow",
            [],
        ),
        # ...the slice the agent actually reads scans, and blocks.
        (
            "oversized_file_read_in_range_still_blocks",
            read("claude", "file_path", offset=1, limit=10),
            big,
            "\n",
            "block",
            (1, 11),
        ),
    ]
    return cases


def compare_read_ranges(tmp):
    """Ranged reads must send exactly the lines the agent asked for."""
    failures = []
    print("\nRead ranges: the lines an agent reads are the lines we scan")
    log = tmp / "requests-read-range.jsonl"
    mock, port = start_mock("secret", log)
    try:
        for name, payload, lines, newline, expected, window in read_range_cases():
            content = newline.join(lines)

            def setup(content=content):
                # Bytes, not write_text: on Windows the latter would translate
                # "\n" to os.linesep and the CRLF fixture would stop being a
                # fixture.
                Path(RANGE_FILE).write_bytes(content.encode())

            verdict_ok, request_ok, py, rs, bodies = compare_one(
                tmp, log, port, f"range-{name}", payload, setup=setup
            )
            report(failures, f"range/{name}", verdict_ok, request_ok, py, rs)

            actual = "block" if b"deny" in py.stdout else "allow"
            if actual != expected:
                failures.append(f"range/{name} (expected {expected}, got {actual})")
                print(f"        ^ expected this read to {expected}, but it did not")

            # Teeth: the exact bytes that reached the API, on both sides. Two
            # properties, and both matter:
            #  - the document is a *verbatim* extract of the file. No newline
            #    rewriting, no stripped "\r": we scan what the agent reads, not
            #    a normalised lookalike of it.
            #  - it is the right window. `splitlines()` here just makes the
            #    check terminator agnostic, so LF and CRLF assert the same
            #    expectation.
            for side in ("python", "rust"):
                sent = [json.loads(body)[0]["document"] for body in bodies[side]]
                if window == []:
                    wanted_lines = None  # nothing must be sent at all
                elif window is None:
                    wanted_lines = lines
                else:
                    wanted_lines = lines[window[0] - 1 : window[1]]
                ok = (
                    sent == []
                    if wanted_lines is None
                    else len(sent) == 1
                    and sent[0] in content
                    and sent[0].splitlines() == wanted_lines
                )
                if not ok:
                    failures.append(f"range/{name} ({side} scanned the wrong lines)")
                    print(
                        f"        ^ {side} sent {len(sent)} document(s), "
                        f"wanted lines {window}: {str(sent)[:160]}"
                    )
    finally:
        mock.kill()
        Path(RANGE_FILE).unlink(missing_ok=True)
    return failures


def content_cases():
    """What a file's *bytes* do. `(name, bytes, verdict, posts, same_document)`.

    A file this hook cannot turn into text is not "skipped", it is **allowed**:
    the read goes through with nothing scanned and nothing said. So every one of
    these has to reach the API, except the oversized one, which Python answers
    from the file size alone and never reads.

    `same_document` is False for the one case where the two sides legitimately
    send different text: charset_normalizer guesses a code page for a BOM-less
    legacy encoding, the native hook decodes lossily. Secrets are ASCII and ASCII
    survives both, so the verdict still has to match — which is what is asserted.
    """
    secret = f"AWS_KEY={CLIENT_ID}\n".encode()
    text = f"AWS_KEY={CLIENT_ID}\n"
    return [
        ("utf8", secret, "block", 1, True),
        # What Notepad's "Unicode" and PowerShell's `Out-File` write.
        ("utf16le_bom", b"\xff\xfe" + text.encode("utf-16-le"), "block", 1, True),
        ("utf16be_bom", b"\xfe\xff" + text.encode("utf-16-be"), "block", 1, True),
        (
            "utf32le_bom",
            b"\xff\xfe\x00\x00" + text.encode("utf-32-le"),
            "block",
            1,
            True,
        ),
        ("utf8_bom", b"\xef\xbb\xbf" + secret, "block", 1, True),
        # The API answers 400 on a raw NUL byte, which used to fail the whole
        # event open; both sides substitute it before sending.
        ("nul_byte", secret + b"\x00trailing\n", "block", 1, True),
        # One byte of a legacy code page in a comment. The two sides render that
        # byte differently, so only the verdict is compared.
        ("one_latin1_byte", b"# caf\xe9\n" + secret, "block", 1, False),
        # Past four times the document ceiling no encoding could bring it under,
        # so Python never reads the file. Reading it first is how a multi-GB
        # `@big.log` became an OOM: no JSON, non-zero exit, unscanned read.
        (
            "over_four_times_the_ceiling",
            b"x" * (5 * 1024 * 1024) + secret,
            "allow",
            0,
            True,
        ),
    ]


def compare_content(tmp):
    """A file's bytes must reach the API whatever encoded them."""
    failures = []
    print("\nFile content: an undecodable or oversized file is an ALLOWED read")
    log = tmp / "requests-content.jsonl"
    mock, port = start_mock("secret", log)
    claude = agent_bases()["claude"]
    payload = {
        **claude,
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": CONTENT_FILE},
    }
    try:
        for name, raw, expected, posts, same_document in content_cases():

            def setup(raw=raw):
                Path(CONTENT_FILE).write_bytes(raw)

            before = len(read_requests(log))
            verdict_ok, request_ok, py, rs, bodies = compare_one(
                tmp, log, port, f"content-{name}", payload, setup=setup
            )
            # One side's requests only; `compare_one` ran both.
            per_side = (len(read_requests(log)) - before) // 2
            label = f"content/{name}"
            if same_document:
                report(failures, label, verdict_ok, request_ok, py, rs)
            else:
                print(f"  [{'MATCH' if verdict_ok else 'DIFF '}] {label}  (req=n/a)")
                if not verdict_ok:
                    failures.append(label)

            actual = verdict_of(py.stdout)
            if actual != expected or per_side != posts:
                failures.append(f"{label} (wanted {expected}/{posts} posts)")
                print(
                    f"        ^ wanted {expected} with {posts} post(s), "
                    f"got {actual} with {per_side}"
                )
            # Teeth for the NUL case: the substitute must be what went out.
            if name == "nul_byte":
                for side in ("python", "rust"):
                    document = json.loads(bodies[side][0])[0]["document"]
                    if "\0" in document or "\x1a" not in document:
                        failures.append(f"{label} ({side} sent a raw NUL)")
                        print(f"        ^ {side}: {document!r}")
    finally:
        mock.kill()
        Path(CONTENT_FILE).unlink(missing_ok=True)
    return failures


def mention_cases():
    """`@`-mentions in a prompt. `(name, prompt, verdict, filename)`.

    A mention is usually relative, and it is resolved against the event's `cwd`;
    a tool `file_path` for the same file is usually absolute. Both must produce
    the same identifier, or the file is scanned twice and cached under two keys.
    """
    return [
        ("relative", f"please check @{CONTENT_NAME}", "block", CONTENT_FILE),
        ("absolute", f"please check @{CONTENT_FILE}", "block", CONTENT_FILE),
        (
            "dot_segments",
            f"please check @./{CONTENT_NAME}",
            "block",
            CONTENT_FILE,
        ),
        (
            "parent_segment",
            f"please check @sub/../{CONTENT_NAME}",
            "block",
            CONTENT_FILE,
        ),
        # A mention of something that is not a file: the prompt itself is all
        # there is to scan, and it carries no secret.
        ("not_a_file", "please check @docs/nope.md", "allow", None),
    ]


def compare_mentions(tmp):
    """A relative `@`-mention resolves to the same file a tool call would read."""
    failures = []
    print("\n@-mentions: a relative mention is the file the agent will read")
    log = tmp / "requests-mentions.jsonl"
    mock, port = start_mock("secret", log)
    claude = {**agent_bases()["claude"], "cwd": CONTENT_DIR}
    try:
        for name, prompt, expected, filename in mention_cases():
            payload = {
                **claude,
                "hook_event_name": "UserPromptSubmit",
                "prompt": prompt,
            }

            def setup():
                Path(CONTENT_FILE).write_text(f"AWS_KEY={CLIENT_ID}\n")

            verdict_ok, request_ok, py, rs, bodies = compare_one(
                tmp, log, port, f"mention-{name}", payload, setup=setup
            )
            report(failures, f"mention/{name}", verdict_ok, request_ok, py, rs)

            actual = verdict_of(py.stdout)
            if actual != expected:
                failures.append(f"mention/{name} (expected {expected}, got {actual})")
                print(f"        ^ expected this mention to {expected}")
            if filename is None:
                continue
            # Teeth: the mention resolved to the absolute path, on both sides.
            for side in ("python", "rust"):
                names = {
                    document["filename"]
                    for body in bodies[side]
                    for document in json.loads(body)
                }
                if filename not in names:
                    failures.append(f"mention/{name} ({side} resolved it elsewhere)")
                    print(f"        ^ {side} sent {sorted(names)}")
    finally:
        mock.kill()
        Path(CONTENT_FILE).unlink(missing_ok=True)
    return failures


def compare_valid_elsewhere(tmp):
    """A prompt with a valid secret mentioning a file with an unchecked one.

    The file blocks first, and `--last-found` would ignore both, so neither
    side may offer it. Only the user-only fields are compared: the rest of a
    Claude prompt block is a known divergence.
    """
    failures = []
    print("\nValid secret in another document: no --last-found")
    log = tmp / "requests-valid-elsewhere.jsonl"
    mock, port = start_mock("secret", log, validity="unknown")
    payload = {
        **agent_bases()["claude"],
        "cwd": CONTENT_DIR,
        "hook_event_name": "UserPromptSubmit",
        "prompt": f"my key is {CLIENT_ID} checked-valid, see @{CONTENT_FILE}",
    }

    def setup():
        Path(CONTENT_FILE).write_text(f"AWS_KEY={CLIENT_SECRET}\n")

    try:
        _, _, py, rs, _ = compare_one(
            tmp, log, port, "valid-elsewhere", payload, setup=setup
        )
        hints = {
            side: user_only_fields(out) for side, out in (("python", py), ("rust", rs))
        }
        if hints["python"] != hints["rust"]:
            failures.append("valid_elsewhere (user-only fields differ)")
            print(f"  [DIFF ] valid_elsewhere: {hints}")
        for side, fields in hints.items():
            hint = "\n".join(fields.values())
            if "- match:" not in hint or "--last-found" in hint:
                failures.append(f"valid_elsewhere ({side} hint: {hint!r})")
                print(f"        ^ {side} offered --last-found or no entry")
        if not failures:
            print("  [OK  ] valid_elsewhere")
    finally:
        mock.kill()
        Path(CONTENT_FILE).unlink(missing_ok=True)
    return failures


# One more file than `maximum_documents_per_scan` (20 in mock_api), so the batch
# has to be split -- and one chunk failing must not discard the others.
MENTIONED_FILES = 21
BATCH_DIR = "/tmp/ggshield-hook-equivalence-batch"


def compare_batches(tmp):
    """A prompt mentioning more files than fit one scan.

    `find_filepaths` returns a set on the Python side, so the *order* of the
    documents is not defined; what must match is which documents were sent and
    how they were split. The secret sits in the last file by name, so it is only
    found if every chunk is scanned.
    """
    failures = []
    print(f"\nBatching: one prompt mentioning {MENTIONED_FILES} files")
    log = tmp / "requests-batch.jsonl"
    mock, port = start_mock("secret", log)
    directory = Path(BATCH_DIR)
    names = [f"file{i:02d}.env" for i in range(MENTIONED_FILES)]
    claude = {**agent_bases()["claude"], "cwd": BATCH_DIR}
    payload = {
        **claude,
        "hook_event_name": "UserPromptSubmit",
        "prompt": "review " + " ".join(f"@{name}" for name in names),
    }

    def setup():
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True)
        for index, name in enumerate(names):
            content = f"AWS_KEY={CLIENT_ID}\n" if index == len(names) - 1 else "clean\n"
            (directory / name).write_text(content)

    try:
        verdict_ok, _, py, rs, bodies = compare_one(
            tmp, log, port, "batch-many-mentions", payload, setup=setup
        )
        print(f"  [{'MATCH' if verdict_ok else 'DIFF '}] batch/many_mentions")
        if not verdict_ok:
            failures.append("batch/many_mentions")
            print(f"        python exit={py.returncode} stdout={py.stdout[:200]!r}")
            print(f"          rust exit={rs.returncode} stdout={rs.stdout[:200]!r}")
        if verdict_of(py.stdout) != "block":
            failures.append("batch/many_mentions (expected a block)")
            print("        ^ the secret in the last mentioned file did not block")
        for side in ("python", "rust"):
            batches = [json.loads(body) for body in bodies[side]]
            sent = sorted(
                document["filename"] for batch in batches for document in batch
            )
            # The prompt payload is scanned too, under a sha256 of its text.
            wanted = sorted(
                [f"{BATCH_DIR}/{name}" for name in names]
                + [next(n for n in sent if IS_SHA256.match(n))]
            )
            if sent != wanted or sorted(len(b) for b in batches) != [2, 20]:
                failures.append(f"batch/many_mentions ({side} split it differently)")
                print(
                    f"        ^ {side} sent {[len(b) for b in batches]} "
                    f"document(s) per scan, {len(sent)} in total"
                )
    finally:
        mock.kill()
        shutil.rmtree(directory, ignore_errors=True)
    return failures


def cached_read_payloads():
    """A Claude Code `Read`, at PreToolUse and then at PostToolUse.

    The pair is the whole point of the verdict cache: both events resolve to the
    same document, but the two *stdin payloads* differ (event name, and Post
    carries the tool response), so `has_already_been_seen` — which debounces on
    raw stdin — cannot collapse them. Only a cache keyed on what we send the API
    can.
    """
    claude = agent_bases()["claude"]

    def read(path, event="PreToolUse"):
        payload = {
            **claude,
            "hook_event_name": event,
            "tool_name": "Read",
            "tool_input": {"file_path": path},
        }
        if event == "PostToolUse":
            payload["tool_response"] = {"content": "whatever the agent got back"}
        return payload

    return read


def write_read_files():
    """READ_FILE and a byte-identical copy under a different name."""
    write_read_file()
    Path(COPY_FILE).write_text(f"AWS_KEY={CLIENT_ID}\n")


def verdict_cache_cases():
    """Clean-verdict cache. `(name, mode, yaml, payloads, posts)`.

    `posts` is the number of /v1/multiscan calls the sequence must produce, and
    it is the assertion: caching is invisible in stdout, so agreeing on the
    verdict proves nothing here.
    """
    read = cached_read_payloads()
    pre_post = [read(READ_FILE), read(READ_FILE, "PostToolUse")]
    ignored = f"version: 2\nsecret:\n  ignored_matches:\n  - match: {CLIENT_ID}\n    name: fp\n"
    return [
        # The saving: one round trip for a read instead of two.
        ("clean_read_costs_one_round_trip", "clean", None, pre_post, 1),
        # A block is never cached — nothing to cache, and nothing that may be
        # answered locally.
        ("a_blocking_verdict_is_never_cached", "secret", None, pre_post, 2),
        # ...and neither is a verdict that is only clean because of *this*
        # project's ignore rules. Caching it would let one project's exclusion
        # allow the same content in a project that does not have it.
        ("a_locally_filtered_verdict_is_never_cached", "secret", ignored, pre_post, 2),
        # Identical content under a different name is a different document: the
        # filename is part of what we send, so it is part of the key.
        (
            "the_filename_is_part_of_the_key",
            "clean",
            None,
            [read(READ_FILE), read(COPY_FILE)],
            2,
        ),
    ]


def run_sequence(tmp, log, port, name, payloads, sides, *, local_config=None):
    """Run several hook events in ONE workdir, so cache state carries over.

    Returns, per side, the request bodies POSTed and the stdout of each run.
    Unlike `compare_one`, the point here is what the *second* invocation does
    with what the first one left behind.
    """
    posts, stdouts = {}, {}
    for side, cmd in sides:
        workdir = make_workdir(tmp, f"{name}-{side}", local_config=local_config)
        write_read_files()
        before = len(read_requests(log))
        stdouts[side] = [
            run(cmd, payload, port, workdir)[0].stdout for payload in payloads
        ]
        posts[side] = [r["body"] for r in read_requests(log)[before:]]
    return posts, stdouts


def compare_verdict_cache(tmp):
    """A clean verdict is remembered; anything else is asked again."""
    failures = []
    print("\nVerdict cache: a clean document is not scanned twice")
    both = (("python", PY_CMD), ("rust", RS_CMD))
    for case, mode, local, payloads, expected in verdict_cache_cases():
        log = tmp / f"requests-cache-{case}.jsonl"
        mock, port = start_mock(mode, log)
        try:
            posts, stdouts = run_sequence(
                tmp, log, port, f"cache-{case}", payloads, both, local_config=local
            )
        finally:
            mock.kill()
        ok = (
            same_requests(posts["python"], posts["rust"])
            and len(stdouts["python"]) == len(stdouts["rust"])
            and all(
                same_stdout(a, b) for a, b in zip(stdouts["python"], stdouts["rust"])
            )
            and len(posts["python"]) == expected
        )
        print(
            f"  [{'MATCH' if ok else 'DIFF '}] cache/{case}  "
            f"(python={len(posts['python'])} rust={len(posts['rust'])} "
            f"scans, wanted {expected})"
        )
        if not ok:
            failures.append(f"cache/{case}")
            for side in ("python", "rust"):
                print(f"        {side} stdout={str(stdouts[side])[:200]}")

    # The two implementations write the same file, in the same format, under the
    # same key. On a machine running both, one warm cache instead of two — and a
    # format drift would show up here rather than as a silent extra round trip.
    print("\nVerdict cache interop: one cache file, either implementation")
    read = cached_read_payloads()
    log = tmp / "requests-cache-interop.jsonl"
    mock, port = start_mock("clean", log)
    # Run it under a non-default `secret:` config too. The config fingerprint is
    # the third NUL-separated field of the key, so a drift in how it is rendered
    # is invisible when every setting is at its default.
    configs = {
        "default": None,
        "filename_only": "version: 2\nsecret:\n  filename_only: true\n",
    }
    try:
        for label, local in configs.items():
            for first, second in (("python", "rust"), ("rust", "python")):
                cmds = {"python": PY_CMD, "rust": RS_CMD}
                name = f"cache-interop-{label}-{first}"
                posts, _ = run_sequence(
                    tmp,
                    log,
                    port,
                    name,
                    [read(READ_FILE)],
                    ((first, cmds[first]),),
                    local_config=local,
                )
                wrote = len(posts[first])
                # Same workdir, so the same cache dir *and* the same config: the
                # second implementation must answer the PostToolUse event from
                # what the first left.
                workdir = tmp / f"{name}-{first}"
                before = len(read_requests(log))
                run(cmds[second], read(READ_FILE, "PostToolUse"), port, workdir)
                reused = len(read_requests(log)) - before == 0
                ok = wrote == 1 and reused
                print(
                    f"  [{'OK  ' if ok else 'FAIL'}] {label}: {first} scanned "
                    f"({wrote} call), "
                    f"{second} {'reused it' if reused else 'scanned again'}"
                )
                if not ok:
                    failures.append(f"cache-interop/{label}/{first}-then-{second}")
    finally:
        mock.kill()
        Path(COPY_FILE).unlink(missing_ok=True)
    return failures


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_mock(mode, request_log, validity="valid"):
    port = free_port()
    env = {
        **os.environ,
        "MODE": mode,
        "REQUEST_LOG": str(request_log),
        "VALIDITY": validity,
    }
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "tests" / "mock_api.py"), str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(200):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.05):
                return proc, port
        except OSError:
            time.sleep(0.02)
    proc.kill()
    raise RuntimeError("mock API did not start")


def make_workdir(
    tmp, name, *, local_config=None, global_config=None, dotenv_files=None
):
    """A throwaway repo: its own HOME, its own config dir, its own git root.

    `dotenv_files` maps a filename to its content, written at the root of the
    repo -- which is both the cwd the hook runs in and its git root, the two
    places `_find_dot_env()` looks.
    """
    workdir = tmp / name
    (workdir / "config").mkdir(parents=True, exist_ok=True)
    (workdir / "home").mkdir(exist_ok=True)
    # `find_local_config_path` resolves the git root, so the fixture has to be
    # a git checkout for a local .gitguardian.yaml to be discoverable at all.
    subprocess.run(
        ["git", "init", "-q"],
        cwd=workdir,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if local_config is not None:
        (workdir / ".gitguardian.yaml").write_text(local_config)
    if global_config is not None:
        (workdir / "home" / ".gitguardian.yaml").write_text(global_config)
    for filename, content in (dotenv_files or {}).items():
        (workdir / filename).write_text(content)
    return workdir


def run(cmd, payload, port, workdir, env_extra=None):
    """Run one hook implementation in a clean, isolated environment.

    `env_extra` overrides that environment; a `None` value *removes* a variable,
    which is how a case proves a setting came from a `.env` and not from the
    environment the hook was started with.
    """
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workdir / "home"),
        # The token never reaches the mock's decision logic; it just has to exist.
        "GITGUARDIAN_API_KEY": "mock-token-not-a-real-secret",
        "GITGUARDIAN_API_URL": f"http://localhost:{port}",
        "GG_CACHE_DIR": str(workdir / "cache"),
        "GG_CONFIG_DIR": str(workdir / "config"),
        "GG_USER_HOME_DIR": str(workdir / "home"),
        # Keep the Python side off the OS keychain entirely.
        "GGSHIELD_NO_KEYRING": "1",
        # Most of these payloads carry a secret, and a PostToolUse verdict raises
        # a desktop banner per side per case.
        "GGSHIELD_NO_NOTIFICATION": "1",
        "GITGUARDIAN_DONT_LOAD_ENV": "1",
        "PYTHONPATH": str(PY_SOURCES),
    }
    for key, value in (env_extra or {}).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    started = time.perf_counter()
    proc = subprocess.run(
        cmd,
        input=json.dumps(payload).encode(),
        capture_output=True,
        cwd=workdir,
        env=env,
    )
    return proc, time.perf_counter() - started


def read_requests(log):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines()]


def write_read_file():
    Path(READ_FILE).write_text(f"AWS_KEY={CLIENT_ID}\n")


def compare_one(
    tmp,
    log,
    port,
    name,
    payload,
    *,
    local_config=None,
    global_config=None,
    setup=None,
    dotenv_files=None,
    env_extra=None,
):
    """Run both sides on one payload.

    Returns (verdict_ok, request_ok, py, rs, bodies), `bodies` being the request
    bodies each side POSTed, keyed by side. `setup` writes the fixture file the
    payload points at, and runs again for each side so neither inherits the
    other's state.
    """
    results, bodies, contexts = {}, {}, {}
    for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
        workdir = make_workdir(
            tmp,
            f"{name}-{side}",
            local_config=local_config,
            global_config=global_config,
            dotenv_files=dotenv_files,
        )
        (setup or write_read_file)()
        before = len(read_requests(log))
        proc, _ = run(cmd, payload, port, workdir, env_extra=env_extra)
        results[side] = proc
        entries = read_requests(log)[before:]
        bodies[side] = [r["body"] for r in entries]
        contexts[side] = [r["context"] for r in entries]
    py, rs = results["python"], results["rust"]
    verdict_ok = same_stdout(py.stdout, rs.stdout) and py.returncode == rs.returncode
    # The scanned document itself must match, not just the verdict: a verdict
    # can agree by luck while the wrong bytes were sent. So must the agent
    # marker and event context the server counts activity from.
    request_ok = (
        same_requests(bodies["python"], bodies["rust"])
        and contexts["python"] == contexts["rust"]
    )
    return verdict_ok, request_ok, py, rs, bodies


def verdict_of(stdout):
    """ "block" or "allow", whichever schema the agent's verdict uses.

    A tool event blocks with `permissionDecision: deny`, a prompt event with
    `decision: block`.
    """
    return "block" if b"deny" in stdout or b'"block"' in stdout else "allow"


def as_json(raw):
    """`(True, value)` if `raw` parses as JSON, else `(False, raw)`."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        return True, json.loads(raw)
    except (ValueError, TypeError):
        return False, raw


# Rust removes the secrets it finds from some agents' session files
# and says so in one sentence of the block message; Python does neither. Only
# that sentence is dropped from Rust's verdict, so every other word still has to
# match. The sentence follows a hard break, or a bare newline in the plain text
# of agents that show the message raw. Remove with the Python ai-hook, which is
# being retired.
SESSION_CLEANUP = re.compile(
    r"(  )?\nggshield also removes (it|them) from the agent's session"
    r" (file on disk|log on disk once the turn ends"
    r"|files on disk once the session is closed, if that is within 30 minutes)\."
)


def without_session_cleanup(value):
    if isinstance(value, str):
        return SESSION_CLEANUP.sub("", value)
    if isinstance(value, dict):
        return {key: without_session_cleanup(item) for key, item in value.items()}
    if isinstance(value, list):
        return [without_session_cleanup(item) for item in value]
    return value


# Rust says what a block prevented ("not sent"), where Python says "not leaked".
# Python's sentence is rewritten into Rust's, so every other word still has to
# match. Remove with the Python ai-hook, which is being retired.
PYTHON_BLOCK_WORDING = (
    (
        re.compile(
            r"The prompt was not sent to the agent and the secrets? (?:was|were)"
            r" not leaked\."
        ),
        "The prompt was not sent to the agent.",
    ),
    (
        re.compile(
            r"The file content was not shown to the agent"
            r" and the (secrets?) (was|were) not leaked\."
        ),
        r"The \1 in this file \2 not sent to the agent.",
    ),
    (
        re.compile(
            r"The (command|tool call) was not executed"
            r" and the (secrets?) (?:was|were) not leaked\."
        ),
        r"The \1 was not executed, so it did not send the \2 anywhere.",
    ),
)


def with_rust_block_wording(value):
    if isinstance(value, str):
        for pattern, replacement in PYTHON_BLOCK_WORDING:
            value = pattern.sub(replacement, value)
        return value
    if isinstance(value, dict):
        return {key: with_rust_block_wording(item) for key, item in value.items()}
    if isinstance(value, list):
        return [with_rust_block_wording(item) for item in value]
    return value


def same_stdout(py, rs):
    """Same verdict on stdout.

    Compared as JSON, so key order and separators are free. Every value still has
    to match exactly, `systemMessage` included: that string is prose the user
    reads.
    """
    if py == rs:
        return True
    py_ok, py_value = as_json(py)
    rs_ok, rs_value = as_json(rs)
    return (
        py_ok
        and rs_ok
        and with_rust_block_wording(py_value) == without_session_cleanup(rs_value)
    )


IS_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def same_document(py, rs):
    """One POSTed document: same content, and a filename that means the same.

    `content`: compared as JSON when both sides parse as JSON (an MCP or
    unrecognised tool's `tool_input` is re-serialised, and the two
    implementations' separators differ), otherwise byte for byte -- a file's
    content must be a verbatim extract.

    `filename`: when it is a content-derived sha256, both sides must produce one
    but the values are allowed to differ, because they are hashes of the two
    serialisations. Anything else is a real path and must match exactly.
    """
    if py.keys() != rs.keys():
        return False
    for key, py_value in py.items():
        rs_value = rs[key]
        if key == "document":
            py_ok, py_json = as_json(py_value)
            rs_ok, rs_json = as_json(rs_value)
            if py_ok and rs_ok:
                if py_json != rs_json:
                    return False
            elif py_value != rs_value:
                return False
        elif key == "filename":
            if IS_SHA256.match(str(py_value)) or IS_SHA256.match(str(rs_value)):
                if not (
                    IS_SHA256.match(str(py_value)) and IS_SHA256.match(str(rs_value))
                ):
                    return False
            elif py_value != rs_value:
                return False
        elif py_value != rs_value:
            return False
    return True


def same_request(py, rs):
    """The /v1/multiscan bodies each side POSTed, document by document."""
    if py == rs:
        return True
    py_ok, py_docs = as_json(py)
    rs_ok, rs_docs = as_json(rs)
    if not (py_ok and rs_ok):
        return False
    if not (isinstance(py_docs, list) and isinstance(rs_docs, list)):
        return py_docs == rs_docs
    if len(py_docs) != len(rs_docs):
        return False
    return all(
        isinstance(a, dict) and isinstance(b, dict) and same_document(a, b)
        for a, b in zip(py_docs, rs_docs)
    )


def same_requests(py, rs):
    """Every request, in order: same count, each one equivalent."""
    return len(py) == len(rs) and all(same_request(a, b) for a, b in zip(py, rs))


def report(failures, label, verdict_ok, request_ok, py, rs):
    status = "MATCH" if verdict_ok else "DIFF "
    req = "req=same" if request_ok else "req=DIFF"
    print(f"  [{status}] {label}  ({req})")
    if verdict_ok and request_ok:
        return
    failures.append(label)
    print(f"        python exit={py.returncode} stdout={py.stdout[:220]!r}")
    print(f"          rust exit={rs.returncode} stdout={rs.stdout[:220]!r}")
    if py.stderr:
        print(f"        python stderr={py.stderr.decode()[:200]!r}")
    if rs.stderr:
        print(f"          rust stderr={rs.stderr.decode()[:200]!r}")


# The keys an agent shows the user and never hands the model. The false-positive
# hint may appear there and nowhere else.
USER_ONLY_KEYS = ("systemMessage", "system_message", "user_message")


def _verdict(out):
    try:
        return json.loads(out.stdout)
    except ValueError:
        return out.stdout.decode(errors="replace")


def _user_only_keys(verdict):
    """USER_ONLY_KEYS, plus the `reason` of a Claude Code blocked prompt: the
    prompt never reaches the model, and Claude Code shows no `systemMessage`
    there. `suppressOriginalPrompt` marks that block and no other."""
    hook = verdict.get("hookSpecificOutput")
    if isinstance(hook, dict) and hook.get("suppressOriginalPrompt"):
        return USER_ONLY_KEYS + ("reason",)
    return USER_ONLY_KEYS


def user_only_fields(out):
    verdict = _verdict(out)
    if not isinstance(verdict, dict):
        return {}
    keys = _user_only_keys(verdict)
    return with_rust_block_wording({k: v for k, v in verdict.items() if k in keys})


def hint_reaches_the_model(out):
    """Whether a verdict hands the model a way to ignore the secret."""
    verdict = _verdict(out)
    if isinstance(verdict, dict):
        keys = _user_only_keys(verdict)
        verdict = {k: v for k, v in verdict.items() if k not in keys}
    seen = json.dumps(verdict) + out.stderr.decode(errors="replace")
    return any(leak in seen for leak in ("secret ignore", "- match:"))


def compare_agents(tmp):
    failures = []
    print("Agents: 6 assistants x their own payload shapes x {clean, secret}")
    # A valid secret gets no false-positive hint; an unchecked one does, which
    # exercises every agent's user-only field.
    for mode, validity in (
        ("clean", "valid"),
        ("secret", "valid"),
        ("secret", "unknown"),
    ):
        label = mode if validity == "valid" else f"{mode}-{validity}"
        log = tmp / f"requests-agents-{label}.jsonl"
        mock, port = start_mock(mode, log, validity=validity)
        try:
            for agent, shapes in agent_payloads().items():
                for shape, payload in shapes.items():
                    name = f"{label}/{agent}/{shape}"
                    verdict_ok, request_ok, py, rs, _ = compare_one(
                        tmp, log, port, name.replace("/", "-"), payload
                    )
                    report(failures, name, verdict_ok, request_ok, py, rs)
                    for side, out in (("python", py), ("rust", rs)):
                        if hint_reaches_the_model(out):
                            failures.append(f"{name} ({side} shows the model the hint)")
                            print(f"        ^ {side} handed the model the hint")
                    # Checked on its own: a known divergence elsewhere in the
                    # verdict must not hide a different hint for the user.
                    if user_only_fields(py) != user_only_fields(rs):
                        failures.append(f"{name} (user-only fields differ)")
                        print("        ^ the user-only fields differ")
        finally:
            mock.kill()
    return failures


def compare_configs(tmp, ignore_sha):
    failures = []
    print("\n.gitguardian.yaml: every key that reaches this path")
    log = tmp / "requests-config.jsonl"
    # Unchecked, unlike the agents matrix: a valid secret gets no false-positive
    # hint, and the guard below needs one.
    mock, port = start_mock("secret", log, validity="unknown")
    # One payload shape is enough here: the variable under test is the config.
    payload = agent_payloads()["claude"]["pre_read"]
    requests_by_case = {}
    try:
        for case, local, global_, expected in config_cases(ignore_sha):
            before = len(read_requests(log))
            verdict_ok, request_ok, py, rs, _ = compare_one(
                tmp,
                log,
                port,
                f"cfg-{case}",
                payload,
                local_config=local,
                global_config=global_,
            )
            report(failures, f"config/{case}", verdict_ok, request_ok, py, rs)
            requests_by_case[case] = [r["body"] for r in read_requests(log)[before:]]

            # Teeth: the config must actually have changed the verdict.
            # `pre_read` blocks via permissionDecision: deny.
            actual = "block" if b"deny" in py.stdout else "allow"
            if actual != expected:
                failures.append(f"config/{case} (expected {expected}, got {actual})")
                print(f"        ^ expected the config to {expected}, but it did not")

            # A block must carry the `ignored_matches` entry that would silence
            # it, in the user-only `systemMessage` and never in what the model
            # reads: both sides agreeing on a message that misplaced it would
            # still read as equivalent.
            if actual == "block":
                entry = f"- match: {ignore_sha}"
                for side, out in (("python", py), ("rust", rs)):
                    verdict = json.loads(out.stdout)
                    if entry not in verdict.get("systemMessage", ""):
                        failures.append(f"config/{case} ({side} has no ignore sha)")
                        print(f"        ^ {side} blocked without the ignore sha")
                    if entry in json.dumps(verdict["hookSpecificOutput"]):
                        failures.append(
                            f"config/{case} ({side} shows the model the sha)"
                        )
                        print(f"        ^ {side} shows the model the ignore sha")
    finally:
        mock.kill()

    # filename_only must change the document filename we send, not the verdict.
    default = requests_by_case.get("no_config", [""])
    only = requests_by_case.get("filename_only", [""])
    if same_requests(default, only):
        failures.append("config/filename_only had no effect on the request")
        print("  [DIFF ] config/filename_only did not change the POSTed filename")
    return failures


def write_exclusion_tree():
    """The same files in both checkouts, so only the project path varies."""
    shutil.rmtree(EXCL_ROOT, ignore_errors=True)
    creds = f"AWS_KEY={CLIENT_ID}\n"
    for project in (EXCL_VENDORED, EXCL_PLAIN):
        for relative in ("src/creds.env", "node_modules/pkg/creds.env", "credentials"):
            target = project / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(creds)
        link = project / "node_modules" / ".cache" / "x"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(project / "credentials")
        if POSIX_ONLY:
            (project / BACKSLASH_NAME).write_text(creds)


def exclusion_cases():
    """(name, project, path read inside it, python verdict, rust verdict)."""
    cases = [
        # Teeth: with nothing excluded, this payload shape does block.
        ("plain_file", EXCL_PLAIN, "src/creds.env", "block", "block"),
        # The checkout's own path runs through `vendor/`. Both sides test the
        # path relative to the event cwd, so `**/vendor/**/*` cannot match on
        # that ancestor and exclude the whole project.
        ("vendor_ancestor", EXCL_VENDORED, "src/creds.env", "block", "block"),
        # A symlink parked in `node_modules` pointing outside it. Both sides
        # resolve it first, so the link's name cannot hide the file.
        (
            "symlink_out_of_node_modules",
            EXCL_PLAIN,
            "node_modules/.cache/x",
            "block",
            "block",
        ),
        # A file that really does live in a vendored tree inside the project
        # must stay excluded on both sides.
        (
            "real_file_in_node_modules",
            EXCL_PLAIN,
            "node_modules/pkg/creds.env",
            "allow",
            "allow",
        ),
    ]
    if POSIX_ONLY:
        # Backslashes are ordinary filename characters here, so neither side may
        # read this name as a `node_modules/` path.
        cases.append(
            ("backslash_filename", EXCL_PLAIN, BACKSLASH_NAME, "block", "block")
        )
    return cases


def compare_hook_context(tmp):
    """Both sides mark agent scans and send the same event context.

    The server counts an agent as active from marked scans only, so the setup
    warm-up must send no scan at all, and a model must never be guessed.
    """
    failures = []
    print("\nHook context: GGShield-Hook-Origin and the event context")
    log = tmp / "requests-context.jsonl"
    mock, port = start_mock("clean", log)
    payloads = agent_payloads()
    mcp_call = {
        **payloads["claude"]["post_bash"],
        "tool_name": "mcp__github__create_issue",
        "tool_input": {"title": "t"},
    }
    # name -> (payload, the context the server must receive)
    cases = {
        "claude_prompt": (
            payloads["claude"]["user_prompt"],
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "UserPromptSubmit",
                "ggshield-session-id": agent_bases()["claude"]["session_id"],
            },
        ),
        "claude_mcp": (
            mcp_call,
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "PostToolUse",
                "ggshield-tool-name": "mcp__github__create_issue",
                "ggshield-tool-class": "mcp",
                "ggshield-mcp-server": "github",
                "ggshield-session-id": agent_bases()["claude"]["session_id"],
            },
        ),
        # Both sides must split an odd run of underscores the same way.
        "claude_mcp_odd_underscores": (
            {**mcp_call, "tool_name": "mcp__foo___tool"},
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "PostToolUse",
                "ggshield-tool-name": "mcp__foo___tool",
                "ggshield-tool-class": "mcp",
                "ggshield-mcp-server": "foo",
                "ggshield-session-id": agent_bases()["claude"]["session_id"],
            },
        ),
        "codex_bash": (
            payloads["codex"]["pre_bash"],
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "PreToolUse",
                "ggshield-tool-name": "Bash",
                "ggshield-tool-class": "shell",
                "ggshield-session-id": agent_bases()["codex"]["session_id"],
                "ggshield-model": "gpt-5.4",
            },
        ),
        "copilot_bash": (
            payloads["copilot"]["pre_bash"],
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "PreToolUse",
                "ggshield-tool-name": "bash",
                "ggshield-tool-class": "shell",
                "ggshield-session-id": agent_bases()["copilot"]["session_id"],
            },
        ),
        # Copilot's MCP tool names carry no prefix: the class is the only MCP signal.
        "copilot_mcp": (
            {
                **payloads["copilot"]["pre_bash"],
                "tool_name": "github-create_issue",
                "tool_input": {"title": "t"},
            },
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "PreToolUse",
                "ggshield-tool-name": "github-create_issue",
                "ggshield-tool-class": "mcp",
                "ggshield-session-id": agent_bases()["copilot"]["session_id"],
            },
        ),
        "codex_write": (
            payloads["codex"]["post_edit"],
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "PostToolUse",
                "ggshield-tool-name": "apply_patch",
                "ggshield-tool-class": "write",
                "ggshield-session-id": agent_bases()["codex"]["session_id"],
                "ggshield-model": "gpt-5.4",
            },
        ),
        "cursor_prompt": (
            payloads["cursor"]["user_prompt"],
            {
                "ggshield-hook-origin": "agent",
                "ggshield-hook-event": "beforeSubmitPrompt",
                "ggshield-session-id": agent_bases()["cursor"]["conversation_id"],
                "ggshield-model": "default",
            },
        ),
    }
    try:
        for name, (payload, expected) in cases.items():
            sent = {}
            for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
                before = len(read_requests(log))
                run(cmd, payload, port, make_workdir(tmp, f"context-{name}-{side}"))
                sent[side] = [
                    entry["context"]
                    for entry in read_requests(log)[before:]
                    if "multiscan" in entry["path"]
                ]
            ok = sent["python"] == sent["rust"] == [expected]
            print(f"  {'OK ' if ok else 'BAD'} context/{name}")
            if not ok:
                failures.append(f"context/{name}")
                print(
                    f"        python: {sent['python']}\n        rust:   {sent['rust']}"
                )

        # `machine setup` pipes `_WARM_UP_EVENT` (ggshield/verticals/ai/installation.py)
        # into the hook only to have it read its token: neither side scans it.
        warm_up = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "ggshield-machine-setup",
            "transcript_path": "ggshield-machine-setup/claude-code.jsonl",
            "prompt": "ggshield setup: checking the AI hook can read its token.",
        }
        for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
            before = len(read_requests(log))
            proc, _ = run(cmd, warm_up, port, make_workdir(tmp, f"warm-up-{side}"))
            entries = read_requests(log)[before:]
            ok = proc.returncode == 0 and proc.stdout == b"" and entries == []
            print(f"  {'OK ' if ok else 'BAD'} context/setup_warm_up ({side})")
            if not ok:
                failures.append(f"context/setup_warm_up/{side}")
                print(f"        exit={proc.returncode} stdout={proc.stdout[:200]!r}")
                print(f"        requests: {entries}")
    finally:
        mock.kill()
    return failures


def probe_steps(stderr):
    """The step names a probed hook reported on stderr."""
    prefix = "ggshield-probe:"
    return [
        json.loads(line[len(prefix) :])["step"]
        for line in stderr.decode(errors="replace").splitlines()
        if line.startswith(prefix)
    ]


def compare_probe(tmp):
    """`machine doctor --probe`: every probe reaches the API, unmarked.

    Both sides run the same event twice: the replay and the verdict cache must
    answer neither, no scan carries the agent marker, and each run reports its
    steps. Then the native hook scans each agent's probe event, as doctor builds
    it in ggshield/verticals/ai/probe.py.
    """
    failures = []
    print("\nProbe: machine doctor --probe")
    log = tmp / "requests-probe.jsonl"
    mock, port = start_mock("clean", log)
    probe_env = {"GGSHIELD_AI_HOOK_PROBE": "eq-probe"}
    try:
        payload = agent_payloads()["claude"]["user_prompt"]
        for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
            workdir = make_workdir(tmp, f"probe-{side}")
            before = len(read_requests(log))
            steps = [
                probe_steps(run(cmd, payload, port, workdir, probe_env)[0].stderr)
                for _ in range(2)
            ]
            contexts = [
                entry["context"]
                for entry in read_requests(log)[before:]
                if "multiscan" in entry["path"]
            ]
            ok = contexts == [{}, {}] and steps == [["started", "token", "scanned"]] * 2
            print(f"  {'OK ' if ok else 'BAD'} probe/repeated ({side})")
            if not ok:
                failures.append(f"probe/repeated/{side}")
                print(f"        steps: {steps}\n        contexts: {contexts}")

        events = json.loads(
            subprocess.run(
                [
                    str(PYTHON),
                    "-c",
                    "import json; from ggshield.verticals.ai.agents import AGENTS;"
                    " from ggshield.verticals.ai.probe import probe_event;"
                    " print(json.dumps({a: probe_event(a, '/tmp') for a in AGENTS}))",
                ],
                capture_output=True,
                check=True,
                env={**os.environ, "PYTHONPATH": str(PY_SOURCES)},
            ).stdout
        )
        for agent, event in events.items():
            before = len(read_requests(log))
            proc, _ = run(
                RS_CMD, event, port, make_workdir(tmp, f"probe-{agent}"), probe_env
            )
            scans = [
                entry
                for entry in read_requests(log)[before:]
                if "multiscan" in entry["path"]
            ]
            ok = (
                probe_steps(proc.stderr) == ["started", "token", "scanned"]
                and len(scans) == 1
                and "ggshield machine doctor" in json.dumps(scans[0])
            )
            print(f"  {'OK ' if ok else 'BAD'} probe/event/{agent} (rust)")
            if not ok:
                failures.append(f"probe/event/{agent}")
                print(f"        stderr: {proc.stderr[:300]!r}\n        scans: {scans}")
    finally:
        mock.kill()
    return failures


def compare_status(tmp):
    """Both sides keep the agent status `machine doctor` reads, in one format.

    A scan, then a run with no token: the status keeps the last scan across the
    failure and names the failure, never the event's content.
    """
    failures = []
    print("\nHook status: the per-agent file machine doctor reads")
    log = tmp / "requests-status.jsonl"
    mock, port = start_mock("clean", log)
    payloads = agent_payloads()["claude"]
    files = {}
    try:
        for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
            workdir = make_workdir(tmp, f"status-{side}")
            run(cmd, payloads["pre_bash"], port, workdir)
            run(cmd, payloads["user_prompt"], port, workdir, NO_TOKEN)
            path = workdir / "cache" / "ai_hook_status_claude-code.json"
            status = json.loads(path.read_text()) if path.exists() else {}
            # Timestamps differ between the sides; their presence must not.
            files[side] = {
                key: type(value).__name__ if key == "last_run" else value
                for key, value in status.items()
                if key != "last_scan"
            } | {"has_last_scan": isinstance(status.get("last_scan"), int)}
    finally:
        mock.kill()
    ok = (
        files["python"] == files["rust"]
        and files["rust"].get("last_outcome") == "failed"
        and files["rust"]["has_last_scan"]
    )
    print(f"  {'OK ' if ok else 'BAD'} status/scan_then_no_token")
    if not ok:
        failures.append("status/scan_then_no_token")
        print(f"        python: {files['python']}\n        rust:   {files['rust']}")
    return failures


def compare_exclusions(tmp):
    """The default ignored-path wildcards: a vendored name vs. a vendored file."""
    failures = []
    print("\nDefault ignored-path wildcards: which reads they may swallow")
    log = tmp / "requests-exclusions.jsonl"
    mock, port = start_mock("secret", log)
    try:
        for case, project, relative, expect_py, expect_rs in exclusion_cases():
            payload = {
                **agent_bases()["claude"],
                "cwd": str(project),
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": str(project / relative)},
            }
            verdict_ok, request_ok, py, rs, _ = compare_one(
                tmp, log, port, f"excl-{case}", payload, setup=write_exclusion_tree
            )
            report(failures, f"exclusion/{case}", verdict_ok, request_ok, py, rs)
            # Each side's own verdict is asserted too: two sides that both stop
            # excluding, or both exclude everything, would still agree.
            for side, out, expected in (
                ("python", py, expect_py),
                ("rust", rs, expect_rs),
            ):
                actual = "block" if b"deny" in out.stdout else "allow"
                if actual != expected:
                    failures.append(f"exclusion/{case} ({side} {actual})")
                    print(f"        ^ {side} {actual}ed, expected {expected}")
    finally:
        mock.kill()
    return failures


# The token each `.env` case installs, and the one the hook is *started* with.
# They differ so the Authorization header the mock logs says which of the two
# won -- python loads the file with `override=True`, so it must be the file's.
DOTENV_TOKEN = "dotenv-token-not-a-real-secret"
ENV_TOKEN = "environment-token-not-a-real-secret"


def dotenv_cases(live, dead):
    """`.env` cases: (name, files, env overrides).

    `live` is the mock this harness started, `dead` a port with nothing on it.

    The harness normally injects credentials through the environment, so every
    case here has to make the `.env` the *only* way to reach the mock: the
    environment either points `GITGUARDIAN_API_URL` at the dead port or carries
    no token at all. An implementation that ignored the file would fail open on a
    dead socket or on a missing token instead of blocking, so none of these can
    pass vacuously.

    Every case is hook-observable: which instance got the POST, which token
    authenticated it, or whether the file was read at all. Parsing forms
    (quoting, `export`, comments) are the `.env` parser's own business and are
    not enumerated here.

    Every case expects a block, because only a scan against the mock can
    produce one.
    """

    return [
        # Precedence: the file beats the same variable already exported.
        (
            "instance_overrides_the_environment",
            {".env": f"GITGUARDIAN_INSTANCE=http://localhost:{live}\n"},
            {"GITGUARDIAN_INSTANCE": f"http://localhost:{dead}"},
        ),
        # A token that exists only in the file: without it there is nothing to
        # authenticate with, so the scan cannot happen at all.
        (
            "api_key_only_in_the_dotenv",
            {".env": f"GITGUARDIAN_API_KEY={DOTENV_TOKEN}\n"},
            {"GITGUARDIAN_API_KEY": None},
        ),
        # ...and one that overrides the exported token. Both sides block either
        # way, so the assertion is the Authorization header the mock logged.
        (
            "api_key_overrides_the_environment",
            {".env": f"GITGUARDIAN_API_KEY={DOTENV_TOKEN}\n"},
            {"GITGUARDIAN_API_KEY": ENV_TOKEN},
        ),
        # The other direction: with loading disabled the file must be ignored, so
        # the block has to come from the environment instead.
        (
            "dont_load_env_ignores_the_file",
            {".env": f"GITGUARDIAN_INSTANCE=http://localhost:{dead}\n"},
            {"GITGUARDIAN_DONT_LOAD_ENV": "1"},
        ),
        # An explicit path wins over the .env in the working directory.
        (
            "dotenv_path_selects_another_file",
            {
                ".env": f"GITGUARDIAN_INSTANCE=http://localhost:{dead}\n",
                "custom.env": f"GITGUARDIAN_INSTANCE=http://localhost:{live}\n",
            },
            {
                "GITGUARDIAN_DOTENV_PATH": "custom.env",
                "GITGUARDIAN_API_URL": f"http://localhost:{dead}",
            },
        ),
        # The common case: a project .env that has nothing to do with ggshield
        # must change nothing, and must not cost a scan.
        (
            "unrelated_variables_change_nothing",
            {".env": "DATABASE_URL=postgres://localhost/app\nDEBUG=1\n"},
            {},
        ),
        # `${...}` interpolation: both sides expand it against the environment,
        # so the instance that gets the POST is the expanded one.
        (
            "interpolated_instance_expands",
            {".env": "GITGUARDIAN_INSTANCE=${GG_MOCK_URL}\n"},
            {
                "GG_MOCK_URL": f"http://localhost:{live}",
                "GITGUARDIAN_INSTANCE": f"http://localhost:{dead}",
            },
        ),
    ]


def compare_dotenv(tmp):
    """A `.env` naming a GITGUARDIAN_* setting must resolve the same both sides.

    Not a detail: a self-hosted customer's `.env` names *their* instance, so
    reading it wrong does not mean "no scan", it means their document content
    posted to somebody else's API.
    """
    failures = []
    print("\n.env: the same instance and token ggshield resolves")
    log = tmp / "requests-dotenv.jsonl"
    mock, port = start_mock("secret", log)
    dead = free_port()
    payload = agent_payloads()["claude"]["pre_read"]
    try:
        for name, files, env_extra in dotenv_cases(port, dead):
            before = len(read_requests(log))
            verdict_ok, request_ok, py, rs, _ = compare_one(
                tmp,
                log,
                port,
                f"dotenv-{name}",
                payload,
                dotenv_files=files,
                # `run()` keeps .env loading off for every other matrix; here it
                # is the thing under test, so clear it -- unless the case sets it
                # back, which is how "disabled means disabled" is asserted.
                env_extra={"GITGUARDIAN_DONT_LOAD_ENV": None, **env_extra},
            )
            entries = read_requests(log)[before:]

            report(failures, f"dotenv/{name}", verdict_ok, request_ok, py, rs)

            # Teeth: a block can only come from a scan against the mock. In the
            # instance cases the .env is the only route to it; the token cases
            # reach it either way, and are asserted on the header below instead.
            # One POST per side, so two in the slice.
            if not (b"deny" in py.stdout and len(entries) == 2):
                failures.append(f"dotenv/{name} (expected block, {len(entries)} scans)")
                print(
                    f"        ^ expected both sides to reach the mock and block, "
                    f"got {len(entries)} scan(s)"
                )
            # ...and for the token cases, *which* token got there.
            if name.startswith("api_key"):
                tokens = {entry["token"] for entry in entries}
                if tokens != {f"Token {DOTENV_TOKEN}"}:
                    failures.append(f"dotenv/{name} (wrong token)")
                    print(f"        ^ the .env token did not win: {sorted(tokens)}")
    finally:
        mock.kill()
    return failures


def compare_machine_identity(tmp):
    """Both sides must send the same `GGShield-Machine-*` headers.

    The server joins hook scans and Python scans on these values: a different
    machine id splits one machine in two on the Endpoints page.
    """
    failures = []
    print("\nMachine identity: the same GGShield-Machine-* headers")
    log = tmp / "requests-machine.jsonl"
    mock, port = start_mock("clean", log)
    payload = agent_payloads()["claude"]["user_prompt"]
    # One home for both sides, so a machine without a hardware id still
    # converges on the shared fallback file.
    home = tmp / "machine-home"
    home.mkdir(exist_ok=True)
    cases = {
        "default": {},
        "ci": {"CI": "true"},
        "opted_out": {"GGSHIELD_NO_ENDPOINT_REGISTRATION": "1"},
        "latin1_username": {"USER": "Clément", "LOGNAME": "Clément"},
    }
    try:
        for name, env_extra in cases.items():
            sent = {}
            for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
                workdir = make_workdir(tmp, f"machine-{name}-{side}")
                before = len(read_requests(log))
                run(
                    cmd,
                    payload,
                    port,
                    workdir,
                    {"GG_USER_HOME_DIR": str(home), **env_extra},
                )
                entries = read_requests(log)[before:]
                sent[side] = entries[0]["machine"] if len(entries) == 1 else None
            hostname_sent = "ggshield-machine-hostname" in (sent["rust"] or {})
            ok = (
                sent["python"] is not None
                and sent["python"] == sent["rust"]
                and "ggshield-machine-id" in sent["rust"]
                and hostname_sent == (name in ("default", "latin1_username"))
                and (
                    name != "latin1_username"
                    or sent["rust"].get("ggshield-machine-username") == "Clément"
                )
            )
            print(f"  {'OK ' if ok else 'BAD'} machine/{name}")
            if not ok:
                failures.append(f"machine/{name}")
                print(
                    f"        python: {sent['python']}\n        rust:   {sent['rust']}"
                )

    finally:
        mock.kill()
    return failures


def extra_cases(tmp):
    """Cases that never reach the API: fail-open, and the deliberate declines."""
    failures = []
    payload = agent_payloads()["claude"]["pre_bash"]

    # 1. Unreachable API. Both sides must fail open: exit 0, continue true,
    #    plus a systemMessage. The wording differs, so only the shape is checked.
    print("\nFail-open (API unreachable, nothing listening):")
    dead_port = free_port()
    for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
        workdir = make_workdir(tmp, f"failopen-{side}")
        proc, _ = run(cmd, payload, dead_port, workdir)
        try:
            body = json.loads(proc.stdout.decode())
        except Exception:
            body = None
        ok = (
            proc.returncode == 0
            and isinstance(body, dict)
            and body.get("continue") is True
            and bool(body.get("systemMessage"))
        )
        print(
            f"  [{'OK  ' if ok else 'FAIL'}] {side}: exit={proc.returncode} {proc.stdout[:100]!r}"
        )
        if not ok:
            failures.append(f"failopen/{side}")

    # 2. Broken config. These are raised while *loading* config, which in
    #    Python happens in the `cli` group callback — before the command's
    #    try/except exists — so they do NOT fail open: stderr, exit 128, no
    #    stdout. Compared against Python rather than asserted, because that
    #    claim is exactly the kind this harness exists to check (the first
    #    version of this port got it wrong).
    print("\nBroken config (exit code and stdout compared against Python):")
    log = tmp / "requests-broken-config.jsonl"
    mock, port = start_mock("secret", log)
    try:
        for case, local in (
            ("unknown_version", "version: 3\n"),
            ("malformed_yaml", "version: 2\nsecret:\n  - [unclosed\n"),
            ("not_a_mapping", "- just\n- a\n- list\n"),
            (
                "ignored_matches_entry_without_match",
                "version: 2\nsecret:\n  ignored_matches:\n  - name: no match key\n",
            ),
        ):
            verdict_ok, request_ok, py, rs, _ = compare_one(
                tmp, log, port, f"broken-{case}", payload, local_config=local
            )
            report(failures, f"config/{case}", verdict_ok, request_ok, py, rs)
    finally:
        mock.kill()

    # 3. A cleartext instance. `validate_instance_url` refuses it, so the token
    #    and the document never leave over plain http; the refusal surfaces as an
    #    ordinary fail-open, warning text included.
    print("\nCleartext instance (compared against Python, warning included):")
    for case, env_extra in (
        ("http_instance", {"GITGUARDIAN_INSTANCE": "http://gg.example.com"}),
        ("http_api_url", {"GITGUARDIAN_API_URL": "http://gg.example.com/exposed"}),
    ):
        log = tmp / f"requests-{case}.jsonl"
        mock, port = start_mock("secret", log)
        try:
            before = len(read_requests(log))
            verdict_ok, request_ok, py, rs, _ = compare_one(
                tmp, log, port, f"cleartext-{case}", payload, env_extra=env_extra
            )
            report(failures, f"cleartext/{case}", verdict_ok, request_ok, py, rs)
            if len(read_requests(log)) != before:
                failures.append(f"cleartext/{case} (something was posted)")
                print("        ^ a document was sent over cleartext http")
        finally:
            mock.kill()

    # 4. A candidate read path that stats but cannot be opened. It is not a
    #    document, and it must not take the rest of the event down with it: the
    #    prompt holds the secret, so both sides have to block.
    print("\nUnreadable candidate (the secret in the same event must still block):")
    unreadable = tmp / "unreadable" / "locked.env"
    mention_payload = {
        **agent_bases()["claude"],
        "hook_event_name": "UserPromptSubmit",
        "prompt": f"compare @{unreadable} with AWS_KEY={CLIENT_ID}",
    }

    def lock_file():
        # Runs once per side, and the previous run left it unwritable.
        unreadable.parent.mkdir(parents=True, exist_ok=True)
        unreadable.unlink(missing_ok=True)
        unreadable.write_text(f"AWS_KEY={CLIENT_ID}\n")
        unreadable.chmod(0o000)

    log = tmp / "requests-unreadable.jsonl"
    mock, port = start_mock("secret", log)
    try:
        verdict_ok, request_ok, py, rs, _ = compare_one(
            tmp, log, port, "unreadable", mention_payload, setup=lock_file
        )
        report(failures, "unreadable/mention", verdict_ok, request_ok, py, rs)
        for side, proc in (("python", py), ("rust", rs)):
            if verdict_of(proc.stdout) != "block":
                failures.append(f"unreadable/mention ({side} did not block)")
                print(f"        ^ {side}: {proc.stdout[:120]!r}")
    finally:
        mock.kill()
        unreadable.chmod(0o600)

    # 5. A payload from no known agent: no verdict at all, and the default
    #    `secret.ai_hook_failure_policy: allow` lets it through.
    print("\nUnrecognized agent (both sides): no stdout, exit 0")
    for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
        workdir = make_workdir(tmp, f"unknown-{side}")
        proc, _ = run(
            cmd,
            {"hook_event_name": "somethingElse", "prompt": "hi"},
            dead_port,
            workdir,
        )
        ok = proc.returncode == 0 and proc.stdout == b""
        print(
            f"  [{'OK  ' if ok else 'FAIL'}] {side}: exit={proc.returncode} "
            f"stdout={proc.stdout!r}"
        )
        if not ok:
            failures.append(f"unknown-agent/{side}")
    return failures


UNKNOWN_AGENT_EVENT = {"hook_event_name": "somethingElse", "prompt": "hi"}
POLICY_ENV = "GITGUARDIAN_AI_HOOK_FAILURE_POLICY"
NO_TOKEN = {"GITGUARDIAN_API_KEY": None}
NOT_SCANNED = b"NOT scanned for secrets"
IGNORED_ENV = b"it must be 'allow' or 'block'"
# (policy, unrecognized-agent exit code)
MODES = (("allow", 0), ("block", 2))


def policy_config(value):
    return f"version: 2\nsecret:\n  ai_hook_failure_policy: {value}\n"


def on_error_cases():
    """(name, payload, local yaml, env overrides, exit, verdict, stderr marker).

    No token, so neither side can scan: what is left to compare is how
    `secret.ai_hook_failure_policy` answers. The expected exit, verdict and
    stderr give the matrix teeth: both sides ignoring the setting would still
    agree.
    """
    claude = agent_payloads()["claude"]["pre_bash"]
    cases = []
    for mode, code in MODES:
        cases.append(
            (
                f"unknown_agent/file_{mode}",
                UNKNOWN_AGENT_EVENT,
                policy_config(mode),
                NO_TOKEN,
                code,
                "allow",
                NOT_SCANNED,
            )
        )
        cases.append(
            (
                f"unknown_agent/env_{mode}",
                UNKNOWN_AGENT_EVENT,
                None,
                {**NO_TOKEN, POLICY_ENV: mode},
                code,
                "allow",
                NOT_SCANNED,
            )
        )
    cases += [
        (
            "unknown_agent/default",
            UNKNOWN_AGENT_EVENT,
            None,
            NO_TOKEN,
            0,
            "allow",
            NOT_SCANNED,
        ),
        (
            "unknown_agent/env_overrides_file",
            UNKNOWN_AGENT_EVENT,
            policy_config("block"),
            {**NO_TOKEN, POLICY_ENV: "allow"},
            0,
            "allow",
            NOT_SCANNED,
        ),
        (
            "unknown_agent/empty_env_keeps_file",
            UNKNOWN_AGENT_EVENT,
            policy_config("block"),
            {**NO_TOKEN, POLICY_ENV: ""},
            2,
            "allow",
            NOT_SCANNED,
        ),
        # Never a non-zero exit over it: agents read exit 2 as a block.
        (
            "unknown_agent/invalid_env_keeps_file",
            UNKNOWN_AGENT_EVENT,
            policy_config("block"),
            {**NO_TOKEN, POLICY_ENV: "maybe"},
            2,
            "allow",
            IGNORED_ENV,
        ),
        (
            "no_token/invalid_env_falls_back_to_allow",
            claude,
            None,
            {**NO_TOKEN, POLICY_ENV: "maybe"},
            0,
            "allow",
            IGNORED_ENV,
        ),
        (
            "no_token/file_block",
            claude,
            policy_config("block"),
            NO_TOKEN,
            0,
            "block",
            NOT_SCANNED,
        ),
        (
            "no_token/env_overrides_file",
            claude,
            policy_config("block"),
            {**NO_TOKEN, POLICY_ENV: "allow"},
            0,
            "allow",
            NOT_SCANNED,
        ),
        (
            "no_token/env_block_overrides_file",
            claude,
            policy_config("allow"),
            {**NO_TOKEN, POLICY_ENV: "block"},
            0,
            "block",
            NOT_SCANNED,
        ),
    ]
    # Nothing to scan: even `block` gives the answer a working scan would.
    bases = agent_bases()
    lifecycle = {
        "claude/session_start": {**bases["claude"], "hook_event_name": "SessionStart"},
        "claude/stop": {**bases["claude"], "hook_event_name": "Stop"},
        "codex/session_start": {**bases["codex"], "hook_event_name": "SessionStart"},
        "cursor/stop": {**bases["cursor"], "hook_event_name": "stop"},
        "vscode/session_start": {**bases["vscode"], "hook_event_name": "SessionStart"},
        "vibe/post_agent": agent_payloads()["vibe"]["post_agent"],
    }
    for mode, _ in MODES:
        for name, payload in lifecycle.items():
            cases.append(
                (
                    f"lifecycle/{mode}/{name}",
                    payload,
                    None,
                    {**NO_TOKEN, POLICY_ENV: mode},
                    0,
                    "allow",
                    NOT_SCANNED,
                )
            )
    # Every agent and event, both modes: each must answer in its own schema.
    for mode, _ in MODES:
        for agent, shapes in agent_payloads().items():
            for shape in ("user_prompt", "pre_bash", "post_bash", "post_edit"):
                if shape not in shapes:
                    continue
                cases.append(
                    (
                        f"no_token/{mode}/{agent}/{shape}",
                        shapes[shape],
                        None,
                        {**NO_TOKEN, POLICY_ENV: mode},
                        0,
                        # Only a tool call is blockable by every agent. A Claude
                        # Edit with no secret found must not take the redacting
                        # continue a found secret gets.
                        (
                            mode
                            if shape == "pre_bash"
                            or (agent, shape) == ("claude", "post_edit")
                            else None
                        ),
                        NOT_SCANNED,
                    )
                )
    return cases


VERIFY_CODE = "ggshield-check-0011aabb"
VERIFY_DIR = Path("/tmp/ggshield-hook-equivalence-verify")
VERIFY_FILE = VERIFY_DIR / "code.txt"
# Under a default ignored-path wildcard on both sides.
VERIFY_EXCLUDED = VERIFY_DIR / "node_modules" / "pkg" / "code.txt"
CLEAR_RECEIPT = "clear receipt"


def verify_cases():
    """`machine doctor --verify`. `(name, agent, events, steps, receipt event)`.

    `steps` are hook events run in one workdir, or CLEAR_RECEIPT. The receipt
    event is what the receipt left at the end must name, None for no receipt.
    """
    claude = {**agent_bases()["claude"], "cwd": str(VERIFY_DIR)}
    other_session = {**claude, "session_id": "0f4e2a77-1d0b-4c39-9a7e-2b5c6d7e8f90"}

    def prompt(text, base=claude):
        return {**base, "hook_event_name": "UserPromptSubmit", "prompt": text}

    def read(path, event="PreToolUse"):
        payload = {
            **claude,
            "hook_event_name": event,
            "tool_name": "Read",
            "tool_input": {"file_path": str(path)},
        }
        if event == "PostToolUse":
            payload["tool_response"] = {"content": "whatever the agent got back"}
        return payload

    bash = {
        **claude,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": f"echo {VERIFY_CODE}"},
    }
    prompts = ["user_prompt"]
    reads = ["pre_tool_use", "post_tool_use"]
    return [
        (
            "prompt",
            "claude-code",
            prompts,
            [prompt(f"echo {VERIFY_CODE}")],
            "user_prompt",
        ),
        ("file_read", "claude-code", reads, [read(VERIFY_FILE)], "pre_tool_use"),
        # Another session of the same agent scans, without the code.
        (
            "other_session",
            "claude-code",
            prompts,
            [prompt("hello", other_session)],
            None,
        ),
        ("wrong_agent", "codex", prompts, [prompt(VERIFY_CODE)], None),
        ("wrong_event", "claude-code", prompts, [bash], None),
        # A second hook config replays the first verdict without scanning.
        (
            "replay",
            "claude-code",
            prompts,
            [prompt(VERIFY_CODE), CLEAR_RECEIPT, prompt(VERIFY_CODE)],
            None,
        ),
        # PostToolUse of the same read is answered from the clean-verdict cache.
        (
            "cache_hit",
            "claude-code",
            reads,
            [read(VERIFY_FILE), CLEAR_RECEIPT, read(VERIFY_FILE, "PostToolUse")],
            None,
        ),
        ("exclusion", "claude-code", reads, [read(VERIFY_EXCLUDED)], None),
        # The prompt text is scanned; the mentioned file holding the code is not.
        (
            "partial_batch",
            "claude-code",
            prompts,
            [prompt(f"check @{VERIFY_EXCLUDED}")],
            None,
        ),
    ]


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump(data, file)


def compare_verify(tmp):
    """Only a fresh scan of the awaited document writes a receipt, the same one."""
    failures = []
    print("\nmachine doctor --verify: who may write the receipt")
    log = tmp / "requests-verify.jsonl"
    mock, port = start_mock("clean", log)
    try:
        for name, agent, events, steps, wanted in verify_cases():
            receipts = {}
            for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
                workdir = make_workdir(tmp, f"verify-{name}-{side}")
                for path in (VERIFY_FILE, VERIFY_EXCLUDED):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(f"{VERIFY_CODE}\n")
                cache = workdir / "cache"
                write_private(
                    cache / "ai_hook_verify.json",
                    {
                        "code": VERIFY_CODE,
                        "agent": agent,
                        "events": events,
                        "expires_at": time.time() + 60,
                    },
                )
                receipt = cache / "ai_hook_verify_receipt.json"
                for step in steps:
                    if step == CLEAR_RECEIPT:
                        # The first step must have written one, or the case
                        # proves nothing.
                        if not receipt.exists():
                            failures.append(
                                f"verify/{name} ({side} wrote no first receipt)"
                            )
                        receipt.unlink(missing_ok=True)
                    else:
                        run(cmd, step, port, workdir)
                receipts[side] = (
                    json.loads(receipt.read_text()) if receipt.exists() else None
                )
            event = {side: r and r.get("event") for side, r in receipts.items()}
            shape_ok = all(
                r is None
                or (
                    r.get("code") == VERIFY_CODE
                    and r.get("agent") == agent
                    and isinstance(r.get("time"), int)
                    and set(r) == {"code", "agent", "event", "time"}
                )
                for r in receipts.values()
            )
            ok = shape_ok and event["python"] == event["rust"] == wanted
            print(
                f"  [{'MATCH' if ok else 'DIFF '}] verify/{name}  "
                f"(python={event['python']} rust={event['rust']}, wanted {wanted})"
            )
            if not ok:
                failures.append(f"verify/{name}")
    finally:
        mock.kill()
        shutil.rmtree(VERIFY_DIR, ignore_errors=True)
    return failures


def compare_on_error(tmp):
    failures = []
    print("\nsecret.ai_hook_failure_policy: a scan that cannot run, x {allow, block}")
    log = tmp / "requests-on-error.jsonl"
    mock, port = start_mock("secret", log)
    try:
        for name, payload, local, env, code, verdict, stderr in on_error_cases():
            verdict_ok, request_ok, py, rs, bodies = compare_one(
                tmp,
                log,
                port,
                f"onerr-{name}".replace("/", "-"),
                payload,
                local_config=local,
                env_extra=env,
            )
            report(failures, f"on_error/{name}", verdict_ok, request_ok, py, rs)
            for side, proc in (("python", py), ("rust", rs)):
                problems = []
                if proc.returncode != code:
                    problems.append(f"exit {proc.returncode}, want {code}")
                if verdict is not None and verdict_of(proc.stdout) != verdict:
                    problems.append(
                        f"verdict {verdict_of(proc.stdout)}, want {verdict}"
                    )
                if verdict == "allow" and b'"continue":false' in proc.stdout.replace(
                    b" ", b""
                ):
                    problems.append("continue: false stops the session")
                if stderr not in proc.stderr:
                    problems.append(f"no {stderr.decode()!r} on stderr")
                if bodies[side]:
                    problems.append("something was posted")
                if problems:
                    failures.append(f"on_error/{name} ({side}: {', '.join(problems)})")
                    print(f"        ^ {side}: {'; '.join(problems)}")
    finally:
        mock.kill()
    return failures


def compare_on_error_unreachable(tmp, mode):
    """The API itself unreachable: the warning names each side's own connection
    error, so only the exit code and the verdict are compared."""
    failures = []
    print(
        f"\nsecret.ai_hook_failure_policy={mode} with the API unreachable (shape only):"
    )
    dead_port = free_port()
    for agent in agent_payloads():
        payload = agent_payloads()[agent]["pre_bash"]
        seen = {}
        for side, cmd in (("python", PY_CMD), ("rust", RS_CMD)):
            workdir = make_workdir(tmp, f"onerr-dead-{mode}-{agent}-{side}")
            proc, _ = run(cmd, payload, dead_port, workdir, {POLICY_ENV: mode})
            seen[side] = (proc.returncode, verdict_of(proc.stdout))
        ok = seen["python"] == seen["rust"] == (0, mode)
        print(f"  [{'OK  ' if ok else 'FAIL'}] {mode}/{agent}: {seen}")
        if not ok:
            failures.append(f"on_error/api_unreachable/{mode}/{agent}")
    return failures


def kiro_payloads():
    """Kiro's own shapes, one per surface: the CLI in camelCase, the IDE in
    PascalCase, `fs_read`/`operations` against `read_file`/`offset`.

    Shapes are copied from the adapter's own research; Kiro has no Python
    implementation to lift fixtures from, which is the point of `check_kiro`.
    """
    cli = {"hook_event_name": "preToolUse", "cwd": "/tmp"}
    ide = {"session_id": "sess_1", "cwd": "/tmp"}
    command = (
        f"aws configure set aws_access_key_id {CLIENT_ID} --secret {CLIENT_SECRET}"
    )
    return {
        # (payload, whether it carries something to scan)
        "cli/user_prompt": (
            {
                "hook_event_name": "userPromptSubmit",
                "cwd": "/tmp",
                "prompt": f"deploy with key {CLIENT_ID} please",
            },
            True,
        ),
        "cli/pre_bash": (
            {**cli, "tool_name": "execute_bash", "tool_input": {"command": command}},
            True,
        ),
        "cli/pre_fs_read": (
            {
                **cli,
                "tool_name": "fs_read",
                "tool_input": {"operations": [{"mode": "Line", "path": READ_FILE}]},
            },
            True,
        ),
        "cli/pre_fs_write": (
            {
                **cli,
                "tool_name": "fs_write",
                "tool_input": {"command": "create", "file_text": f"KEY={CLIENT_ID}"},
            },
            True,
        ),
        "cli/post_bash": (
            {
                "hook_event_name": "postToolUse",
                "cwd": "/tmp",
                "tool_name": "execute_bash",
                "tool_input": {"command": "printenv"},
                "tool_response": {"success": True, "result": [f"KEY={CLIENT_ID}"]},
            },
            True,
        ),
        "ide/pre_read_file": (
            {
                **ide,
                "hook_event_name": "PreToolUse",
                "tool_name": "read_file",
                "tool_input": {"path": READ_FILE, "offset": 0, "limit": 20},
            },
            True,
        ),
        # No tool and no prompt: recognised, parsed, and scanned for nothing.
        "ide/session_start": (
            {**ide, "hook_event_name": "SessionStart"},
            False,
        ),
    }


def check_kiro(tmp):
    """Kiro, asserted rather than diffed: the Rust hook is its only
    implementation, so there is no Python side to compare against.

    The contract is `Agent::Kiro` in output.rs: nothing ever reaches stdout, a
    block on a prompt or a pre-tool call is stderr with exit 2, and everything
    else exits 0. A payload that carries something to scan must also reach the
    API, otherwise a silent parse failure would read as a clean allow.
    """
    failures = []
    print("\nKiro (Rust-only, asserted): exit codes, stderr, and what was sent")
    for mode in ("clean", "secret"):
        log = tmp / f"requests-kiro-{mode}.jsonl"
        mock, port = start_mock(mode, log)
        try:
            for name, (payload, scannable) in kiro_payloads().items():
                workdir = make_workdir(tmp, f"kiro-{mode}-{name.replace('/', '-')}")
                write_read_file()
                before = len(read_requests(log))
                proc, _ = run(RS_CMD, payload, port, workdir)
                sent = len(read_requests(log)) > before
                blocks = mode == "secret" and payload["hook_event_name"] in (
                    "userPromptSubmit",
                    "preToolUse",
                    "PreToolUse",
                )
                expected_code = 2 if blocks else 0
                ok = (
                    proc.returncode == expected_code
                    and proc.stdout == b""
                    and bool(proc.stderr) == blocks
                    and sent == scannable
                )
                print(f"  [{'OK  ' if ok else 'FAIL'}] {mode}/{name}")
                if not ok:
                    failures.append(f"kiro/{mode}/{name}")
                    print(
                        f"        exit={proc.returncode} (want {expected_code}) "
                        f"stdout={proc.stdout[:120]!r} "
                        f"stderr={proc.stderr[:120]!r} sent={sent} (want {scannable})"
                    )
        finally:
            mock.kill()
    return failures


def junie_payloads():
    """Junie CLI's shapes: Claude Code's wire protocol plus `project_path`.

    Field names copied from the hook payload builder in Junie's own jar
    (`DefaultExternalHookRuntime.buildStdinJson`): `hook_event_name` and `cwd`
    always, `session_id` and `project_path` when the session provides them.
    """
    base = {"session_id": "sess-1", "cwd": "/tmp", "project_path": "/tmp"}
    command = (
        f"aws configure set aws_access_key_id {CLIENT_ID} --secret {CLIENT_SECRET}"
    )
    return {
        # (payload, whether it carries something to scan)
        "user_prompt": (
            {
                **base,
                "hook_event_name": "UserPromptSubmit",
                "prompt": f"deploy with key {CLIENT_ID} please",
            },
            True,
        ),
        "pre_bash": (
            {
                **base,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": command, "run_in_background": False},
            },
            True,
        ),
        "pre_read": (
            {
                **base,
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": READ_FILE},
            },
            True,
        ),
        "pre_write": (
            {
                **base,
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "/tmp/out.env",
                    "content": f"K={CLIENT_ID}",
                },
            },
            True,
        ),
        # Junie 26.12.2's `tool_response`: text only, so the hook replaces it.
        "post_bash": (
            {
                **base,
                "hook_event_name": "PostToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat creds.txt"},
                "tool_response": {
                    "output": f"{CLIENT_ID} {CLIENT_SECRET}",
                    "exit_code": 0,
                    "stdout": f"{CLIENT_ID} {CLIENT_SECRET}",
                    "stderr": "",
                    "interrupted": False,
                    "isImage": False,
                },
                "tool_use_id": "call-1",
                "duration_ms": 12,
            },
            True,
        ),
        # With `json`, which the model also reads, the hook blocks instead.
        "post_json": (
            {
                **base,
                "hook_event_name": "PostToolUse",
                "tool_name": "mcp_tool",
                "tool_input": {},
                "tool_response": {"output": "done", "json": {"key": CLIENT_ID}},
            },
            True,
        ),
        # These four carry nothing to scan, and must still parse rather than be
        # refused as another agent's.
        # `cwd` is Junie's own home, not the workspace: the project is what a
        # relative read path resolves against. Captured from a real session.
        "session_start": (
            {
                **base,
                "cwd": "/Users/someone/.junie",
                "hook_event_name": "SessionStart",
                "source": "startup",
            },
            False,
        ),
        "stop": (
            {
                **base,
                "hook_event_name": "Stop",
                "stop_hook_active": False,
                "last_assistant_message": "done",
            },
            False,
        ),
        "stop_failure": (
            {
                **base,
                "hook_event_name": "StopFailure",
                "error": "rate_limit",
                "error_details": "429 Too Many Requests",
            },
            False,
        ),
        # The real SessionEnd envelope, captured from Junie 26.8.31: two keys
        # and nothing else, so `buildStdinJson`'s "cwd always" does not hold
        # here. With no `project_path` no adapter answers to it, which is the
        # unrecognized-agent answer (exit 0 under the default
        # `ai_hook_failure_policy: allow`) rather than a verdict. Harmless because
        # ggshield installs no SessionEnd hook: the event carries nothing to scan.
        "session_end": (
            {"hook_event_name": "SessionEnd", "reason": "prompt_input_exit"},
            False,
            0,
        ),
    }


def check_junie(tmp):
    """Junie, asserted rather than diffed: the Rust hook is its only
    implementation, so there is no Python side to compare against.

    The contract is `Agent::Junie` in output.rs, which is Claude Code's: JSON on
    stdout and exit 0 always, a block spelled `permissionDecision` on a tool
    call and `decision` on a prompt, and a withheld tool output spelled
    `updatedToolOutput` alone. A payload that carries something to scan
    must also reach the API, otherwise a silent parse failure would read as a
    clean allow.
    """
    failures = []
    print("\nJunie (Rust-only, asserted): verdict schema, exit code, and what was sent")
    for mode in ("clean", "secret"):
        log = tmp / f"requests-junie-{mode}.jsonl"
        mock, port = start_mock(mode, log)
        try:
            for name, case in junie_payloads().items():
                payload, scannable = case[0], case[1]
                expected_code = case[2] if len(case) > 2 else 0
                workdir = make_workdir(tmp, f"junie-{mode}-{name}")
                write_read_file()
                before = len(read_requests(log))
                proc, _ = run(RS_CMD, payload, port, workdir)
                sent = len(read_requests(log)) > before
                blocks = mode == "secret" and scannable
                verdict = (
                    "block"
                    if b"updatedToolOutput" in proc.stdout
                    else verdict_of(proc.stdout)
                )
                if expected_code:
                    # No agent answers to it, so there is no verdict to read.
                    ok = proc.returncode == expected_code and proc.stdout == b""
                else:
                    ok = (
                        proc.returncode == 0
                        and verdict == ("block" if blocks else "allow")
                        and sent == scannable
                    )
                print(f"  [{'OK  ' if ok else 'FAIL'}] {mode}/{name}")
                if not ok:
                    failures.append(f"junie/{mode}/{name}")
                    print(
                        f"        exit={proc.returncode} (want {expected_code}) "
                        f"verdict={verdict} "
                        f"(want {'block' if blocks else 'allow'}) "
                        f"sent={sent} (want {scannable}) "
                        f"stdout={proc.stdout[:160]!r}"
                    )
        finally:
            mock.kill()
    return failures


def bench(tmp, iterations):
    """Latency, alternating sides so machine load hits both equally.

    Two scenarios per side:
      no-api   a payload with nothing to scan, so no /multiscan call is made.
               This is pure startup + config + token resolution.
      full     a real scan against the localhost mock.

    Each side keeps ONE workdir across iterations, warmed by a throwaway run
    first. That is the steady state a developer actually sees: ggshield's
    auth-check cache is already populated, so it does not re-verify the token
    over the network on every hook call. The payload changes every iteration so
    the duplicate-payload debounce never short-circuits either side.
    """
    mock, port = start_mock("clean", tmp / "bench-requests.jsonl")

    def payload_for(i, scannable):
        base = {
            "session_id": f"bench-{i}",
            "transcript_path": "/home/u/.claude/projects/p/x.jsonl",
            "cwd": "/tmp",
        }
        if scannable:
            return {
                **base,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": f"echo benchmark iteration {i}"},
            }
        # Nothing to scan: no tool_input at all, so no API call is made.
        return {
            **base,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {},
        }

    results = {}
    try:
        for scenario, scannable in (("no-api", False), ("full", True)):
            sides = [("python", PY_CMD), ("rust", RS_CMD)]
            if FROZEN.exists():
                sides.insert(1, ("frozen", FROZEN_CMD))
            timings = {side: [] for side, _ in sides}

            for side, cmd in sides:
                # Warm-up run, not measured: fills the auth-check cache.
                workdir = make_workdir(tmp, f"bench-{scenario}-{side}")
                run(cmd, payload_for(-1, scannable), port, workdir)

            for i in range(iterations):
                order = list(sides)
                if i % 2:
                    order.reverse()
                for side, cmd in order:
                    workdir = tmp / f"bench-{scenario}-{side}"
                    _, elapsed = run(cmd, payload_for(i, scannable), port, workdir)
                    timings[side].append(elapsed * 1000)
            results[scenario] = timings
    finally:
        mock.kill()

    print(f"\nLatency, {iterations} runs per side per scenario, alternating sides.")
    print(
        "Wall clock of the whole process, measured by the parent (fork+exec included)."
    )
    for scenario, timings in results.items():
        print(f"\n  {scenario}:")
        p50s = {}
        for side, samples in timings.items():
            samples.sort()
            p50s[side] = samples[len(samples) // 2]
            print(
                f"    {side:7} p50={p50s[side]:7.1f} ms  "
                f"p90={samples[int(len(samples) * 0.9)]:7.1f} ms  "
                f"min={samples[0]:7.1f} ms  max={samples[-1]:7.1f} ms"
            )
        for baseline in ("python", "frozen"):
            if baseline in p50s:
                print(
                    f"    -> vs {baseline}: {p50s[baseline] / p50s['rust']:.0f}x faster "
                    f"at p50, {p50s[baseline] - p50s['rust']:.0f} ms saved per hook call"
                )


# Every comparison main() runs, with a stable ID and its cost in seconds (one
# serial run), used to balance --shard. A group keeps its stateful sequences
# (cache, debounce, verify) together, and uses fixed /tmp paths, so shards run
# on separate runners, never side by side on one host.
GROUPS = [
    ("agents", lambda tmp, sha: compare_agents(tmp), 99),
    ("config", lambda tmp, sha: compare_configs(tmp, sha), 21),
    ("range", lambda tmp, sha: compare_read_ranges(tmp), 13),
    ("content", lambda tmp, sha: compare_content(tmp), 6),
    ("mention", lambda tmp, sha: compare_mentions(tmp), 3),
    ("valid_elsewhere", lambda tmp, sha: compare_valid_elsewhere(tmp), 1),
    ("batch", lambda tmp, sha: compare_batches(tmp), 1),
    ("cache", lambda tmp, sha: compare_verdict_cache(tmp), 8),
    ("dotenv", lambda tmp, sha: compare_dotenv(tmp), 5),
    ("machine_identity", lambda tmp, sha: compare_machine_identity(tmp), 3),
    ("context", lambda tmp, sha: compare_hook_context(tmp), 6),
    ("probe", lambda tmp, sha: compare_probe(tmp), 2),
    ("status", lambda tmp, sha: compare_status(tmp), 1),
    ("exclude", lambda tmp, sha: compare_exclusions(tmp), 4),
    ("verify", lambda tmp, sha: compare_verify(tmp), 7),
    ("extra", lambda tmp, sha: extra_cases(tmp), 37),
    ("on_error", lambda tmp, sha: compare_on_error(tmp), 47),
    (
        "on_error_unreachable_allow",
        lambda tmp, sha: compare_on_error_unreachable(tmp, "allow"),
        116,
    ),
    (
        "on_error_unreachable_block",
        lambda tmp, sha: compare_on_error_unreachable(tmp, "block"),
        116,
    ),
    ("kiro", lambda tmp, sha: check_kiro(tmp), 1),
    ("junie", lambda tmp, sha: check_junie(tmp), 1),
]


def shard_groups(shard, shards):
    """The group IDs of one shard: heaviest group to the lightest shard."""
    loads, buckets = [0] * shards, [[] for _ in range(shards)]
    for gid, _, cost in sorted(GROUPS, key=lambda g: (-g[2], g[0])):
        k = min(range(shards), key=lambda i: (loads[i], i))
        loads[k] += cost
        buckets[k].append(gid)
    return buckets[shard]


def aggregate(paths):
    """The failures of every shard report, or None when a group did not run
    exactly once."""
    reports = [json.loads(Path(p).read_text()) for p in paths]
    ran = [gid for report in reports for gid in report["groups"]]
    problems = [
        f"group {gid}: ran {ran.count(gid)} times"
        for gid, _, _ in GROUPS
        if ran.count(gid) != 1
    ]
    problems += [
        f"unknown group {gid}" for gid in sorted(set(ran) - {g[0] for g in GROUPS})
    ]
    for line in problems:
        print(line)
    if problems:
        print(f"\nRESULT: {len(problems)} SHARD ACCOUNTING PROBLEM(S)")
        return None
    print(f"{len(GROUPS)} groups from {len(reports)} shard report(s)")
    return [failure for report in reports for failure in report["failures"]]


def judge(failures):
    # Expected, tracked divergences: the gate stays green for these but
    # still reddens on anything new. Every entry needs a reason and a
    # removal condition.
    #
    # Two kinds live here. The first two are Python bugs the Rust hook does
    # not reproduce, and they go away when Python is fixed. The rest are
    # deliberate Rust-side improvements that are not being back-ported,
    # because the Python ai-hook is being retired: Rust is the reference
    # implementation now. They all go away with it. Anything new still has
    # to be justified here, so the gate keeps catching accidental drift in
    # the parsing, the request body and the other agents' contracts.
    quoted_command = (
        "Rust also sends the Bash command, in the request that scans its output, "
        "when the agent cannot replace that output: the leak notification quotes "
        "the command, and censors the secrets found in it. Python scans the output "
        "alone. Remove with the Python ai-hook, which is being retired; Rust is the "
        "reference implementation and this change is not back-ported."
    )
    known_divergences = {
        "clean/cursor/post_bash": quoted_command,
        "clean/vscode/post_bash": quoted_command,
        "secret/cursor/post_bash": quoted_command,
        "secret/vscode/post_bash": quoted_command,
        "secret/vibe/post_bash": (
            "Vibe already replaced `tool_output_text` with the reason, so the "
            "secret reached the model on neither side. Rust says the output "
            "was withheld; Python still tells the user to revoke. Remove with "
            "the Python ai-hook, which is being retired; Rust is the reference "
            "implementation and this change is not back-ported."
        ),
        "secret/vibe/post_bash_failed": (
            "Vibe already replaced `tool_output_text` with the reason, so the "
            "secret reached the model on neither side. Rust says the output "
            "was withheld; Python still tells the user to revoke. Remove with "
            "the Python ai-hook, which is being retired; Rust is the reference "
            "implementation and this change is not back-ported."
        ),
        "secret/codex/post_bash": (
            "Codex already replaces a blocked tool result, so the secret "
            "never reached the model on either side. Rust says so; Python "
            "still tells the user the secret was exposed and to revoke it. "
            "Remove with the Python ai-hook, which is being retired; Rust "
            "is the reference implementation and this change is not "
            "back-ported."
        ),
        "secret/copilot/post_bash": (
            "Copilot CLI already replaces a blocked tool result, so the "
            "secret never reached the model on either side. Rust says so; "
            "Python still tells the user the secret was exposed and to "
            "revoke it. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change "
            "is not back-ported."
        ),
        "secret/copilot_desktop/post_bash": (
            "Copilot CLI already replaces a blocked tool result, so the "
            "secret never reached the model on either side. Rust says so; "
            "Python still tells the user the secret was exposed and to "
            "revoke it. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change "
            "is not back-ported."
        ),
        "secret/claude/post_bash": (
            "Rust returns `hookSpecificOutput.updatedToolOutput`, so the "
            "command output holding the secret is replaced before Claude reads "
            "it, and the message says the output was withheld instead of "
            "telling the user to revoke. Python passes the output through with "
            "a warning beside it. Remove with the Python ai-hook, which is "
            "being retired; Rust is the reference implementation and this "
            "change is not back-ported."
        ),
        "secret/claude/user_prompt": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "mention/relative": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "mention/absolute": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "mention/dot_segments": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "mention/parent_segment": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "batch/many_mentions": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "cache/a_blocking_verdict_is_never_cached": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "unreadable/mention": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "on_error/no_token/block/claude/user_prompt": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it and suppresses the "
            "original prompt, as for a secret. Remove with the Python ai-hook, "
            "which is being retired; Rust is the reference implementation and "
            "this change is not back-ported."
        ),
        "on_error/no_token/block/claude/post_edit": (
            "Claude Code reads `additionalContext` only under "
            "`hookSpecificOutput`, so the top-level copy Python still emits has "
            "never reached the model. Rust drops it; `reason` already carries "
            "the same text. Remove with the Python ai-hook, which is being "
            "retired; Rust is the reference implementation and this change is "
            "not back-ported."
        ),
        "on_error/no_token/block/claude/post_bash": (
            "Rust returns `hookSpecificOutput.updatedToolOutput`, so the "
            "unscanned command output is replaced by the warning before "
            "Claude reads it. Python blocks with the warning beside the "
            "output. Remove with the Python ai-hook, which is being retired; "
            "Rust is the reference implementation and this change is not "
            "back-ported."
        ),
    }

    # The unchecked-secret pass of the agents matrix diverges for the same
    # reasons as its valid-secret twin.
    def known_reason(name):
        twin = name.replace("secret-unknown/", "secret/", 1)
        return known_divergences.get(name) or known_divergences.get(twin)

    known = [f for f in failures if known_reason(f)]
    unexpected = [f for f in failures if not known_reason(f)]
    for name in known:
        print(f"\nKNOWN DIVERGENCE (expected, tracked): {name}")
        print(f"  reason: {known_reason(name)}")
    if unexpected:
        print(f"\nRESULT: {len(unexpected)} UNEXPECTED DIFFERENCES")
        for name in unexpected:
            print(f"  - {name}")
        return 1
    if known:
        print(f"\nRESULT: OK ({len(known)} known divergence(s), 0 unexpected)")
    else:
        print("\nRESULT: EQUIVALENT")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bench", type=int, metavar="N")
    parser.add_argument("--list", action="store_true", help="print the group IDs")
    parser.add_argument("--shard", metavar="K/N", help="run shard K (0-based) of N")
    parser.add_argument("--report", help="write the groups run and raw failures here")
    parser.add_argument("--aggregate", nargs="*", metavar="REPORT")
    args = parser.parse_args()
    if args.list:
        print("\n".join(gid for gid, _, _ in GROUPS))
        return 0
    if args.aggregate is not None:
        failures = aggregate(args.aggregate)
        return 1 if failures is None else judge(failures)
    groups = GROUPS
    if args.shard:
        shard, shards = (int(x) for x in args.shard.split("/"))
        if not 0 <= shard < shards:
            parser.error("--shard K/N needs 0 <= K < N")
        wanted = shard_groups(shard, shards)
        groups = [g for g in GROUPS if g[0] in wanted]

    if not RUST.exists():
        sys.exit(f"build it first: cargo build --release ({RUST} missing)")
    if not PYTHON.exists():
        sys.exit(f"missing Python venv at {PYTHON}")

    sys.path.insert(0, str(ROOT / "tests"))
    import mock_api

    # The config matrix uses the `pre_read` payload, which scans
    # READ_FILE, so the ignore sha must be the one for that file.
    ignore_sha = mock_api.ignore_sha(f"AWS_KEY={CLIENT_ID}\n")
    tmp = Path(tempfile.mkdtemp(prefix="ggshield-hook-eq-"))
    try:
        failures = []
        for gid, compare, _ in groups:
            started = time.perf_counter()
            failures += compare(tmp, ignore_sha)
            print(f"[group {gid}: {time.perf_counter() - started:.1f}s]")
        if args.bench:
            bench(tmp, args.bench)
        if args.report:
            # A shard only records; the aggregate applies the known divergences.
            Path(args.report).write_text(
                json.dumps({"groups": [g[0] for g in groups], "failures": failures})
            )
            print(f"{len(failures)} raw difference(s): {failures}")
            return 0
        return judge(failures)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(EXCL_ROOT, ignore_errors=True)
        Path(READ_FILE).unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())
