import re
from pathlib import Path

import cache_prune as cp
import pytest


FIXTURES = Path(__file__).parent / "fixtures"
WORKFLOWS = Path(__file__).parents[2] / ".github" / "workflows"
LF_HASH = "c25e85178ea2d051f49762b05c1667cab5aea23b62bc85b7a8aac1a1ac60041b"


def entry(key, ref="refs/heads/main"):
    return {"id": len(key), "key": key, "ref": ref, "size_in_bytes": 1}


def keys(entries):
    return sorted(e["key"] for e in entries)


def test_real_snapshot_drops_older_generations_of_complete_groups_only(capsys):
    cp.main(
        [
            "--repo=GitGuardian/ggshield",
            "--snapshot",
            str(FIXTURES / "caches-2026-12-21.json"),
            "--current",
            f"cargo-rustjob|={LF_HASH}",
            "--current",
            "grype-db-=2026-12-21",
            "--dry-run",
        ]
    )
    out = capsys.readouterr().out
    # macOS saved the current key; its two older generations go.
    assert re.findall(r"would delete .* (\S+)$", out, re.M) == [
        "cargo-rustjob|macOS|ARM64|06863a652bf76728bac17ed38855414ab97197e783289139af89246a2173b621",
        "cargo-rustjob|macOS|ARM64|382962c81e3f7d3f1850edcb9cd477fffffc707e65e4419e419f7a39f50930a6",
    ]
    # Windows hashed a CRLF checkout, and Linux has no current key: both stay. So do
    # the grype copies of pull requests, which are not main's.
    assert "2 of 35 entries of refs/heads/main" in out


def test_a_group_without_its_current_key_is_kept():
    entries = [entry("cargo-debug|Linux|X64|" + "a" * 64)]
    assert cp.stale_entries(entries, {"cargo-debug|": "b" * 64}) == []


def test_the_current_key_and_other_families_stay():
    current_key = "cargo-debug|Linux|X64|" + "b" * 64
    entries = [
        entry(current_key),
        entry("cargo-debug|Linux|X64|" + "a" * 64),
        entry("cargo-release|Linux|X64|" + "a" * 64),
        entry("cargo-debug|Windows|X64|" + "a" * 64),
    ]
    stale = cp.stale_entries(entries, {"cargo-debug|": "b" * 64})
    assert keys(stale) == ["cargo-debug|Linux|X64|" + "a" * 64]


def test_date_suffixes_group_one_family():
    entries = [entry("grype-db-2026-12-19"), entry("grype-db-2026-12-20")]
    assert keys(cp.stale_entries(entries, {"grype-db-": "2026-12-20"})) == [
        "grype-db-2026-12-19"
    ]


@pytest.mark.parametrize("value", ["cargo-debug|=", "cargo-debug|", "=" + "a" * 64])
def test_an_empty_prefix_or_suffix_is_refused(value):
    with pytest.raises(SystemExit):
        cp.parse_current([value])


def test_the_prune_hashes_the_files_of_the_rust_cache_keys():
    # A key that hashes other files than the prune never matches its current suffix,
    # so its old generations would silently stay.
    keyed = set()
    for path in WORKFLOWS.glob("*.yml"):
        for line in path.read_text().splitlines():
            if "cargo-debug|" in line or "cargo-release|" in line:
                keyed.update(re.findall(r"hashFiles\(([^)]*)\)", line))
    prune = (WORKFLOWS / "cache-prune.yml").read_text()
    pruned = re.findall(r"RUST_HASH: \$\{\{ hashFiles\(([^)]*)\) \}\}", prune)
    assert len(pruned) == 1
    assert keyed == set(pruned)
