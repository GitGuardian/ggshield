import json
import logging
import subprocess
import sys
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, List, Sequence, Set, TextIO

import click


DEFAULT_WORK_DIR = (Path(__file__).parent / ".perfbench").absolute()

REPO_DIR = Path(__file__).parents[2].absolute()

# The PyPI simple index, which uv installs from by default
PYPI_INDEX_URL = "https://pypi.org/simple/ggshield/"


@dataclass
class RawReportEntry:
    """Represent an entry in the benchmark.json file"""

    version: str
    dataset: str
    command: str
    duration: float


@dataclass
class RawReport:
    """Represent the fields stored in the benchmark.json file"""

    versions: List[str]
    entries: List[RawReportEntry] = field(default_factory=list)

    def add_entry(self, entry: RawReportEntry) -> None:
        self.entries.append(entry)

    def save(self, fp: TextIO) -> None:
        json.dump(
            asdict(self),
            fp,
            sort_keys=True,
            indent=True,
        )

    @staticmethod
    def load(fp: TextIO) -> "RawReport":
        dct = json.load(fp)
        entries = [RawReportEntry(**x) for x in dct["entries"]]
        return RawReport(dct["versions"], entries)


def venv_bin(venv_dir: Path, name: str) -> Path:
    return venv_dir / "bin" / name


def check_run(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, **kwargs)


work_dir_option = click.option(
    "-w",
    "--work-dir",
    help="Where to store benchmark script work files.",
    default=DEFAULT_WORK_DIR,
    type=click.Path(path_type=Path),
)


def get_raw_report_path(work_dir: Path) -> Path:
    return work_dir / "benchmark.json"


def get_published_versions() -> Set[str]:
    """Return the ggshield versions PyPI serves"""
    request = urllib.request.Request(
        PYPI_INDEX_URL, headers={"Accept": "application/vnd.pypi.simple.v1+json"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return set(json.load(response)["versions"])


def find_latest_prod_version() -> str:
    """
    Assumes we are in a ggshield checkout: returns the version of the latest tag
    published on PyPI. A new tag reaches PyPI only when its release workflow ends.
    """
    # List latest v* tag first, with v1.0.0 above v1.0.0rc1
    out = check_run(
        [
            "git",
            "-c",
            "versionsort.suffix=rc",
            "tag",
            "--list",
            "v*",
            "--sort=-v:refname",
        ],
        capture_output=True,
        text=True,
    )
    published = get_published_versions()
    for line in out.stdout.splitlines():
        version = line[1:]
        if version in published:
            return version
        logging.info("Skipping %s: not on PyPI", version)
    sys.exit("No v* tag matches a release on PyPI")
