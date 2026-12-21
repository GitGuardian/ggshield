import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Dict, List, Optional, Sequence, Tuple

import click
from perfbench_utils import (
    REPO_DIR,
    RawReport,
    RawReportEntry,
    find_latest_prod_version,
    get_raw_report_path,
    venv_bin,
    work_dir_option,
)


DEFAULT_GGSHIELD_VERSIONS = ["prod", "current"]

REPO_BENCHMARK_COMMANDS = [
    ("secret", "scan", "--exit-zero", "path", "-ry", "."),
    ("secret", "scan", "--exit-zero", "commit-range", "HEAD~6.."),
]

DOCKER_IMAGES = ["ubuntu:22.04", "busybox:1.36.0-musl"]


def run_uv(args: Sequence[str]) -> None:
    """
    Run uv with the checkout configuration disabled: `[tool.uv] exclude-newer` would
    otherwise hide a release published in the last 3 days, and a benchmarked release
    should be resolved the way a user gets it.
    """
    out = subprocess.run(
        ["uv", "--no-config", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if out.returncode > 0:
        logging.error("`uv %s` failed", " ".join(args))
        # Use print() here, otherwise the output is unreadable because logging ignores \n characters
        print(out.stdout, file=sys.stderr)
        sys.exit(128)


def get_checkout_bin(name: str) -> Path:
    """Return a command of the checkout venv, the one `uv sync` creates"""
    path = venv_bin(REPO_DIR / ".venv", name)
    if not path.is_file():
        logging.error("No %s in %s, run `uv sync` first", name, path.parent)
        sys.exit(1)
    return path


def install_ggshield(venv_dir: Path, version: str) -> Path:
    """
    Install a released version of ggshield in its own venv, return the path to the
    ggshield command.

    The venv is built from the checkout interpreter and targeted explicitly: running
    `uv` from the checkout would otherwise resolve against the checkout venv, making
    the benchmark compare the current tree with itself, and letting uv pick the
    interpreter would compare two Python versions.
    """
    ggshield_path = venv_bin(venv_dir, "ggshield")
    if ggshield_path.is_file():
        logging.info("ggshield %s is already installed in %s", version, venv_dir)
        return ggshield_path

    logging.info("Installing ggshield %s in %s", version, venv_dir)
    run_uv(["venv", "--python", str(get_checkout_bin("python")), str(venv_dir)])
    run_uv(
        [
            "pip",
            "install",
            "--python",
            str(venv_bin(venv_dir, "python")),
            f"ggshield=={version}",
        ]
    )
    assert ggshield_path.is_file(), ggshield_path
    return ggshield_path


def setup_ggshield(work_dir: Path, version: str) -> Path:
    """
    Return the path to the ggshield command for `version`, installing it in the work
    dir if needed
    """
    if version == "current":
        return get_checkout_bin("ggshield")

    if version == "prod":
        version = find_latest_prod_version()
        logging.info("Latest prod version is %s", version)

    path = Path(version)
    if path.is_file():
        return path.resolve()

    return install_ggshield(work_dir / "ggshields" / version, version)


def log_ggshield_version(version: str, ggshield_path: Path) -> None:
    """Record what each leg really runs, so a mislabelled leg is visible in the log"""
    out = subprocess.run(
        [str(ggshield_path), "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    logging.info(
        "Benchmarking '%s' with %s (%s)", version, ggshield_path, out.stdout.strip()
    )


def run_benchmark_command(
    report: RawReport,
    version: str,
    dataset: str,
    ggshield_path: Path,
    command: Tuple[str, ...],
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> None:
    command_str = " ".join(command)

    logging.info(
        "Benchmarking version='%s', command='%s', dataset='%s'",
        version,
        command_str,
        dataset,
    )

    cmd = [str(ggshield_path)] + list(command)
    start = time.time()
    out = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=str(cwd) if cwd else None,
        env=env,
    )
    duration = time.time() - start
    logging.info("Command took %f seconds", duration)
    if out.returncode > 0:
        logging.error("Command failed with exit code %d", out.returncode)
        # Use print() here, otherwise the output is unreadable because logging ignores \n characters
        print(out.stdout, file=sys.stderr)
        sys.exit(1)

    report.add_entry(
        RawReportEntry(
            version=version,
            dataset=dataset,
            command=command_str,
            duration=duration,
        )
    )


def run_repo_command(
    report: RawReport,
    version: str,
    ggshield_path: Path,
    repo_dir: Path,
    command: Tuple[str, ...],
) -> None:
    run_benchmark_command(
        report, version, repo_dir.name, ggshield_path, command, repo_dir
    )


def run_docker_command(
    report: RawReport,
    version: str,
    ggshield_path: Path,
    docker_image: str,
) -> None:
    command = ("secret", "scan", "docker", docker_image)
    with TemporaryDirectory() as cache_dir:
        # Set $GG_CACHE_DIR to a temporary directory so that caching does not affect
        # benchmark results
        env = dict(**os.environ, GG_CACHE_DIR=cache_dir)
        run_benchmark_command(
            report, version, docker_image, ggshield_path, command, env=env
        )


def pull_docker_image(docker_image: str):
    """Pull the docker image so that the first run of `secret scan docker` does not
    include the time to download the image"""
    logging.info("Pulling Docker image %s", docker_image)
    subprocess.run(["docker", "pull", docker_image], check=True)


@click.command(
    epilog='VERSION can be "prod" for the latest version published on PyPI and "current" for'
    " the version from the current branch.",
)
@work_dir_option
@click.option(
    "-V",
    "--version",
    "versions",
    multiple=True,
    default=DEFAULT_GGSHIELD_VERSIONS,
    metavar="VERSION",
    help="Versions of ggshield to benchmark. Use prod and current if not set. May be set multiple times.",
)
@click.option(
    "-r",
    "--repository",
    "repositories",
    multiple=True,
    default=[],
    help="Repositories to bench against. Must be a directory name from the work directory.",
)
@click.option(
    "--only-docker",
    is_flag=True,
    default=False,
    help="Only run docker benchmarks",
)
@click.option(
    "--repeats",
    default=1,
    help="Number of times to repeat each command (no repeat by default).",
)
def run_cmd(
    work_dir: Path,
    versions: List[str],
    repositories: List[str],
    only_docker: bool,
    repeats: int,
) -> None:
    """Run the benchmark.

    Default values for VERSION are `prod` and `current`.

    - `prod`: assumes $PWD is a checkout of ggshield repository. Use the latest `vX.Y.Z` tag published on PyPI.
    - `current`: uses the `ggshield` executable from the checkout venv.

    The first version is the reference."""
    ggshield_paths = [(v, setup_ggshield(work_dir, v)) for v in versions]
    for version, ggshield_path in ggshield_paths:
        log_ggshield_version(version, ggshield_path)

    # Prepare repository list
    base_repo_dir = work_dir / "repositories"
    if not base_repo_dir.exists():
        logging.error("No repositories directory in %s, run `setup` first", work_dir)
        sys.exit(1)

    if only_docker:
        repository_paths = []
    else:
        if repositories:
            repository_paths = [base_repo_dir / r for r in repositories]
            for path in repository_paths:
                if not path.exists():
                    logging.error("No such repository '%s'", path)
                    sys.exit(1)
        else:
            repository_paths = [
                r for r in base_repo_dir.glob("*") if (r / ".git").exists()
            ]

    # Run the benchmark
    report = RawReport(versions=[x[0] for x in ggshield_paths])

    for repository_path in repository_paths:
        for command in REPO_BENCHMARK_COMMANDS:
            # Loop on `repeats` and then on `version` to ensure runs for the different
            # versions are interleaved. This should avoid getting different results
            # between versions if the performance of the API changes during the
            # benchmark.
            for _ in range(repeats):
                for version, ggshield_path in ggshield_paths:
                    run_repo_command(
                        report, version, ggshield_path, repository_path, command
                    )

    for docker_image in DOCKER_IMAGES:
        pull_docker_image(docker_image)
        for _ in range(repeats):
            for version, ggshield_path in ggshield_paths:
                run_docker_command(report, version, ggshield_path, docker_image)

    # Save results
    report_path = get_raw_report_path(work_dir)
    with report_path.open("w") as fp:
        report.save(fp)

    logging.info("Raw report has been generated in %s", report_path)
