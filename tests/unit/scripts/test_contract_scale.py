import contract_scale as cs
import pytest


def make_source(root, layout):
    for command, n in layout.items():
        for i in range(n):
            case = root / command / f"case{i}"
            (case / "expected").mkdir(parents=True)
            (case / "test.yaml").write_text("command: [version]\n")
    return root


@pytest.mark.parametrize("total", [1, 7, 100, 1000])
def test_allocation_is_proportional_and_exact(total):
    shares = cs.allocate({"a": 6, "b": 3, "c": 1}, total)
    assert sum(shares.values()) == total
    assert shares["a"] >= shares["b"] >= shares["c"]


def test_generation_is_deterministic_unique_and_isolated(tmp_path):
    source = make_source(tmp_path / "contract", {"scan": 3, "auth": 1})
    out = tmp_path / "contract_scale"
    assert cs.generate(10, 7, source, out) == 10
    first = sorted(p.parent.relative_to(out) for p in out.glob("*/*/test.yaml"))
    assert len(first) == len(set(first)) == 10
    # Each real case of a command is used before any is used again.
    scan = [p.name.split("__")[0] for p in first if p.parts[0] == "scan"]
    assert sorted(set(scan)) == ["case0", "case1", "case2"]
    assert (out / "conftest.py").exists()

    assert cs.generate(10, 7, source, out) == 10
    again = sorted(p.parent.relative_to(out) for p in out.glob("*/*/test.yaml"))
    assert again == first


def test_generation_refuses_a_folder_it_did_not_create(tmp_path):
    source = make_source(tmp_path / "contract", {"scan": 1})
    out = tmp_path / "contract_scale"
    out.mkdir()
    with pytest.raises(SystemExit):
        cs.generate(1, 0, source, out)
