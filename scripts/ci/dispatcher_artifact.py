#!/usr/bin/env python3
"""Pack, unpack and verify the release dispatcher that CI compiles once per OS.

The ``build_dispatcher`` job packs ``rust/target/release/ggshield`` with a
manifest into a tar (a tar keeps the executable bit, which an Actions artifact
alone does not). Consumers unpack it and ``hatch_build.py`` verifies it again
before putting it in a wheel. Verification has two outcomes besides success:

- ``Rejected``: the artifact is damaged, tampered with or from another run.
  The job fails.
- ``Incompatible``: the artifact is sound but was built for another tuple
  (OS, target, libc, sources, toolchain...). The job compiles the dispatcher.

Standard library only, and Python 3.9 compatible: ``hatch_build.py`` loads this
file inside the isolated build environment of every supported interpreter.
"""

import argparse
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Dict, List


SCHEMA = 1
MANIFEST = "manifest.json"
BINARY = "ggshield.exe" if sys.platform == "win32" else "ggshield"

# Mirrors hatch_build.MACOS_TARGETS: macOS wheels carry a universal2 binary.
MACOS_TARGETS = ["aarch64-apple-darwin", "x86_64-apple-darwin"]
ARCHS = {
    "amd64": "x86_64",
    "x86_64": "x86_64",
    "arm64": "aarch64",
    "aarch64": "aarch64",
}

# Environment variables that change what `cargo build --release` produces.
FLAG_VARS = (
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_TARGET",
)
FLAG_PREFIXES = ("CARGO_PROFILE_RELEASE_", "CARGO_TARGET_")

EXIT_REJECTED = 2
EXIT_INCOMPATIBLE = 3


class Rejected(Exception):
    """The artifact must not be used, nor replaced by a local build."""


class Incompatible(Exception):
    """The artifact is sound but does not match this build: compile instead."""


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _version(root: Path) -> str:
    # Same assignment rust/build.rs reads into GGSHIELD_VERSION.
    source = (root / "ggshield" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r"""^__version__\s*=\s*["']([^"']+)["']""", source, re.M)
    if match is None:
        raise Incompatible("no __version__ in ggshield/__init__.py")
    return match.group(1)


def _targets() -> List[str]:
    if sys.platform == "darwin":
        return MACOS_TARGETS
    machine = platform.machine().lower()
    arch = ARCHS.get(machine, machine)
    if sys.platform == "win32":
        return [f"{arch}-pc-windows-msvc"]
    if sys.platform.startswith("linux"):
        env = "gnu" if platform.libc_ver()[0] == "glibc" else "musl"
        return [f"{arch}-unknown-linux-{env}"]
    return [f"{arch}-{sys.platform}"]


def build_tuple(root: Path) -> Dict[str, object]:
    """What a dispatcher built here, from this checkout, must have been built for."""
    paths = ["rust", "ggshield/__init__.py"]
    dirty = _git(root, "status", "--porcelain", "--untracked-files=all", "--", *paths)
    if dirty:
        raise Incompatible(f"uncommitted changes in the dispatcher sources:\n{dirty}")
    toolchain = (root / "rust" / "rust-toolchain.toml").read_text(encoding="utf-8")
    channel = re.search(r'^channel\s*=\s*"([^"]+)"', toolchain, re.M)
    signing = "unsigned"
    if sys.platform == "darwin" and os.environ.get("MACOS_P12_FILE"):
        signing = "macos"
    elif sys.platform == "win32" and os.environ.get("SM_API_KEY"):
        signing = "windows"
    return {
        "version": _version(root),
        # Content, not commit: the tree of rust/ (build.rs, Cargo.lock,
        # .cargo/config.toml...) and the file build.rs reads the version from.
        "rust_tree": _git(root, "rev-parse", "HEAD:rust"),
        "version_blob": _git(root, "rev-parse", "HEAD:ggshield/__init__.py"),
        "os": sys.platform,
        "targets": _targets(),
        "libc": " ".join(platform.libc_ver()).strip(),
        "toolchain": channel.group(1) if channel else "",
        "lockfile_sha256": _sha256(root / "rust" / "Cargo.lock"),
        "profile": "release",
        "features": "default",
        "flags": {
            k: v
            for k, v in sorted(os.environ.items())
            if k in FLAG_VARS or k.startswith(FLAG_PREFIXES)
        },
        "signing": signing,
    }


def _rustc_host(root: Path) -> str:
    rustc = subprocess.run(
        ["rustc", "-vV"], cwd=root / "rust", capture_output=True, text=True, check=True
    ).stdout
    host = re.search(r"^host: (\S+)", rustc, re.M)
    return host.group(1) if host else ""


def pack(root: Path, binary: Path, out: Path) -> Dict[str, object]:
    if binary.name != BINARY or not binary.is_file():
        raise Rejected(f"expected a {BINARY} file, got {binary}")
    expected = build_tuple(root)
    # hatch_build.py checks the macOS slices with lipo; elsewhere the target
    # derived from the platform must be the one rustc built for.
    if sys.platform != "darwin" and [_rustc_host(root)] != expected["targets"]:
        raise Incompatible(
            f"rustc builds for {_rustc_host(root)}, not {expected['targets']}"
        )
    manifest = {
        "schema": SCHEMA,
        "tuple": expected,
        "sha256": _sha256(binary),
        "provenance": {
            "commit": _git(root, "rev-parse", "HEAD"),
            "github_sha": os.environ.get("GITHUB_SHA", ""),
            "run_id": os.environ.get("GITHUB_RUN_ID", ""),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        },
    }
    data = json.dumps(manifest, indent=2, sort_keys=True).encode()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w") as tar:
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(data)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
        tar.add(binary, arcname=BINARY)
    return manifest


def unpack(tar_path: Path, dest: Path) -> Path:
    """Extract the two expected regular files, keeping the executable bit."""
    if dest.exists() and any(dest.iterdir()):
        raise Rejected(f"{dest} is not empty")
    try:
        with tarfile.open(tar_path) as tar:
            members = tar.getmembers()
            names = sorted(m.name for m in members)
            if len(members) != 2 or MANIFEST not in names:
                raise Rejected(f"{tar_path} holds {names}, not a manifest and a binary")
            for member in members:
                if (
                    not member.isfile()
                    or Path(member.name).name != member.name
                    or member.name in ("", ".", "..")
                ):
                    raise Rejected(
                        f"{tar_path} holds an unexpected entry {member.name!r}"
                    )
            dest.mkdir(parents=True, exist_ok=True)
            for member in members:
                target = dest / member.name
                data = tar.extractfile(member)
                if data is None:
                    raise Rejected(f"{tar_path} has no data for {member.name!r}")
                with data as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(target, member.mode & 0o755)
    except (tarfile.TarError, OSError) as error:
        raise Rejected(f"cannot unpack {tar_path}: {error}") from error
    return dest


def verify(directory: Path, root: Path) -> Path:
    """The verified binary in ``directory``, an unpacked artifact."""
    entries = sorted(directory.iterdir()) if directory.is_dir() else []
    others = [p for p in entries if p.name != MANIFEST]
    if len(entries) != 2 or len(others) != 1 or not others[0].is_file():
        raise Rejected(
            f"{directory} must hold {MANIFEST} and one binary, holds {[p.name for p in entries]}"
        )
    binary = others[0]
    try:
        manifest = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
        recorded, digest = manifest["tuple"], manifest["sha256"]
        run_id = manifest["provenance"]["run_id"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Rejected(f"unreadable manifest in {directory}: {error!r}") from error
    if manifest.get("schema") != SCHEMA:
        raise Rejected(f"manifest schema {manifest.get('schema')!r}, expected {SCHEMA}")
    if _sha256(binary) != digest:
        raise Rejected(f"{binary.name} does not match the SHA-256 in its manifest")
    current_run = os.environ.get("GITHUB_RUN_ID")
    if current_run and run_id != current_run:
        raise Rejected(f"artifact from run {run_id!r}, this is run {current_run}")

    expected = build_tuple(root)
    diffs = [
        f"{key}: artifact {recorded.get(key)!r}, here {expected.get(key)!r}"
        for key in sorted(set(expected) | set(recorded))
        if expected.get(key) != recorded.get(key)
    ]
    if diffs:
        raise Incompatible("built for another tuple:\n  " + "\n  ".join(diffs))
    if binary.name != BINARY:
        raise Rejected(f"binary named {binary.name}, expected {BINARY}")
    if os.name == "posix" and not os.access(binary, os.X_OK):
        raise Rejected(f"{binary} lost its executable bit")
    return binary


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[2]
    )
    commands = parser.add_subparsers(dest="command", required=True)
    pack_cmd = commands.add_parser(
        "pack", help="write the binary and its manifest to a tar"
    )
    pack_cmd.add_argument("--binary", type=Path, required=True)
    pack_cmd.add_argument("--out", type=Path, required=True)
    unpack_cmd = commands.add_parser(
        "unpack", help="unpack and verify, print the binary path"
    )
    unpack_cmd.add_argument("tar", type=Path)
    unpack_cmd.add_argument("dest", type=Path)
    verify_cmd = commands.add_parser(
        "verify", help="verify an unpacked artifact, print the binary path"
    )
    verify_cmd.add_argument("dir", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command == "pack":
            manifest = pack(args.root, args.binary, args.out)
            print(json.dumps(manifest, indent=2, sort_keys=True), file=sys.stderr)
            return 0
        directory = (
            unpack(args.tar, args.dest) if args.command == "unpack" else args.dir
        )
        print(verify(directory, args.root))
        return 0
    except Rejected as error:
        print(f"dispatcher artifact rejected: {error}", file=sys.stderr)
        return EXIT_REJECTED
    except Incompatible as error:
        print(f"dispatcher artifact incompatible: {error}", file=sys.stderr)
        return EXIT_INCOMPATIBLE


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
