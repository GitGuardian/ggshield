import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import dispatcher_artifact as da
import pytest


BINARY_BYTES = b"\x7fELF fake dispatcher"


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def commit_file(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    git(root, "add", relative)
    git(root, "commit", "-q", "-m", relative)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A checkout with the files the tuple reads, and a built dispatcher."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    commit_file(root, "ggshield/__init__.py", '__version__ = "1.2.3"\n')
    commit_file(root, "rust/rust-toolchain.toml", '[toolchain]\nchannel = "1.96.0"\n')
    commit_file(root, "rust/Cargo.lock", "version = 4\n")
    (root / "rust" / ".gitignore").write_text("/target\n")
    git(root, "add", "rust/.gitignore")
    git(root, "commit", "-q", "-m", "ignore target")
    binary = root / "rust" / "target" / "release" / da.BINARY
    binary.parent.mkdir(parents=True)
    binary.write_bytes(BINARY_BYTES)
    binary.chmod(0o755)
    monkeypatch.setattr(da, "_rustc_host", lambda root: da._targets()[0])
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    for var in ("RUSTFLAGS", "MACOS_P12_FILE", "SM_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    return root


@pytest.fixture
def unpacked(repo, tmp_path):
    tar = tmp_path / "dispatcher.tar"
    da.pack(repo, repo / "rust" / "target" / "release" / da.BINARY, tar)
    return da.unpack(tar, tmp_path / "unpacked")


def test_round_trip_keeps_binary_and_executable_bit(repo, unpacked):
    binary = da.verify(unpacked, repo)
    assert binary.name == ("ggshield.exe" if sys.platform == "win32" else "ggshield")
    assert binary.read_bytes() == BINARY_BYTES
    if os.name == "posix":
        assert binary.stat().st_mode & 0o111
    manifest = json.loads((unpacked / da.MANIFEST).read_text())
    assert manifest["tuple"]["version"] == "1.2.3"
    assert manifest["provenance"]["run_id"] == "100"


def test_bad_digest_is_rejected(repo, unpacked):
    (unpacked / da.BINARY).write_bytes(b"tampered")
    with pytest.raises(da.Rejected, match="SHA-256"):
        da.verify(unpacked, repo)


def test_missing_binary_is_rejected(repo, unpacked):
    (unpacked / da.BINARY).unlink()
    with pytest.raises(da.Rejected, match="one binary"):
        da.verify(unpacked, repo)


def test_artifact_from_another_run_is_rejected(repo, unpacked, monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "101")
    with pytest.raises(da.Rejected, match="run '100'"):
        da.verify(unpacked, repo)


@pytest.mark.skipif(os.name != "posix", reason="no executable bit on Windows")
def test_lost_executable_bit_is_rejected(repo, unpacked):
    (unpacked / da.BINARY).chmod(0o644)
    with pytest.raises(da.Rejected, match="executable bit"):
        da.verify(unpacked, repo)


def test_wrong_version_is_incompatible(repo, unpacked):
    commit_file(repo, "ggshield/__init__.py", '__version__ = "1.2.4"\n')
    with pytest.raises(da.Incompatible, match="version"):
        da.verify(unpacked, repo)


def test_stale_revision_is_incompatible(repo, unpacked):
    commit_file(repo, "rust/src/main.rs", "fn main() {}\n")
    with pytest.raises(da.Incompatible, match="rust_tree"):
        da.verify(unpacked, repo)


def test_uncommitted_source_change_is_incompatible(repo, unpacked):
    (repo / "rust" / "Cargo.lock").write_text("version = 5\n")
    with pytest.raises(da.Incompatible, match="uncommitted"):
        da.verify(unpacked, repo)


def test_stale_binary_in_target_is_not_used(repo, unpacked):
    (repo / "rust" / "target" / "release" / da.BINARY).write_bytes(b"stale")
    assert da.verify(unpacked, repo).read_bytes() == BINARY_BYTES


def test_wrong_target_is_incompatible(repo, unpacked):
    manifest = json.loads((unpacked / da.MANIFEST).read_text())
    manifest["tuple"]["targets"] = ["riscv64gc-unknown-linux-gnu"]
    (unpacked / da.MANIFEST).write_text(json.dumps(manifest))
    with pytest.raises(da.Incompatible, match="targets"):
        da.verify(unpacked, repo)


def test_different_flags_are_incompatible(repo, unpacked, monkeypatch):
    monkeypatch.setenv("RUSTFLAGS", "-C opt-level=1")
    with pytest.raises(da.Incompatible, match="flags"):
        da.verify(unpacked, repo)


def test_pack_refuses_a_binary_rustc_did_not_target(repo, tmp_path, monkeypatch):
    if sys.platform == "darwin":
        pytest.skip("macOS slices are checked by lipo in hatch_build.py")
    monkeypatch.setattr(da, "_rustc_host", lambda root: "riscv64gc-unknown-linux-gnu")
    with pytest.raises(da.Incompatible, match="rustc builds for"):
        da.pack(
            repo, repo / "rust" / "target" / "release" / da.BINARY, tmp_path / "x.tar"
        )


@pytest.mark.parametrize("extra", ["../evil", "other"])
def test_unpack_rejects_unexpected_entries(repo, tmp_path, extra):
    tar = tmp_path / "dispatcher.tar"
    da.pack(repo, repo / "rust" / "target" / "release" / da.BINARY, tar)
    with tarfile.open(tar, "a") as archive:
        archive.add(repo / "ggshield" / "__init__.py", arcname=extra)
    with pytest.raises(da.Rejected):
        da.unpack(tar, tmp_path / "unpacked")
    assert not (tmp_path / "evil").exists()


def test_cli_exit_codes(repo, tmp_path, monkeypatch, capsys):
    tar = tmp_path / "dispatcher.tar"
    binary = repo / "rust" / "target" / "release" / da.BINARY
    assert (
        da.main(
            ["--root", str(repo), "pack", "--binary", str(binary), "--out", str(tar)]
        )
        == 0
    )
    dest = tmp_path / "out"
    assert da.main(["--root", str(repo), "unpack", str(tar), str(dest)]) == 0
    assert capsys.readouterr().out.strip() == str(dest / da.BINARY)

    commit_file(repo, "ggshield/__init__.py", '__version__ = "9.9.9"\n')
    assert da.main(["--root", str(repo), "verify", str(dest)]) == da.EXIT_INCOMPATIBLE
    (dest / da.BINARY).write_bytes(b"tampered")
    assert da.main(["--root", str(repo), "verify", str(dest)]) == da.EXIT_REJECTED


RUNNER = Path(__file__).parents[3] / "scripts" / "run-functional-tests"


@pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"), reason="bash script"
)
@pytest.mark.parametrize(
    "make_args",
    [
        lambda d: ["--wheel", str(d / "missing.whl")],
        lambda d: ["--wheel"],
        lambda d: ["--wheel", str(d / "a.whl"), str(d / "b.whl")],
    ],
    ids=["missing", "no-path", "several"],
)
def test_functional_runner_rejects_bad_wheel_args(tmp_path, make_args):
    for name in ("a.whl", "b.whl"):
        (tmp_path / name).write_bytes(b"")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "keep.whl").write_bytes(b"")
    result = subprocess.run(
        ["bash", str(RUNNER), *make_args(tmp_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2, result.stderr
    assert "--wheel" in result.stderr
    # Only the default path may touch dist/
    assert (tmp_path / "dist" / "keep.whl").exists()
