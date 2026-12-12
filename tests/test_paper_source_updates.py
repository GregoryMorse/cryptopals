"""Regression cases for evidence transport, change propagation and curve checks."""

import copy
import json
import sys
from graphlib import CycleError
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_curve_scope_snapshot as curves  # noqa: E402
import check_paper_source_updates as papers  # noqa: E402


@pytest.mark.parametrize(
    ("default", "raw"),
    [
        ("CRLF", b"first\r\nsecond\nthird\nlast\r\ntrailer"),
        ("LF", b"first\nsecond\r\nthird\r\nlast\ntrailer"),
    ],
)
def test_mixed_checkout_keeps_the_unterminated_line(default, raw):
    normalized = papers.normalize_lf(raw)
    layout = {"default": default, "invert": [[2, 3]]}
    assert papers.restore_checkout(normalized, layout) == raw
    assert (
        papers.normalize_lf(papers.restore_checkout(normalized, layout)) == normalized
    )


@pytest.mark.parametrize("runs", [[], [[0, 1]], [[2, 1]], [[1, 2], [2, 3]], [[5, 5]]])
def test_bad_transport_ranges_are_rejected(runs):
    with pytest.raises(ValueError):
        papers.restore_checkout(b"a\nb\nc\nd\n", {"default": "LF", "invert": runs})


def test_reverse_closure_reaches_all_branches_once_and_skips_clean_ancestors():
    graph = {
        "Top": ["One", "Two"],
        "Two": ["Base"],
        "One": ["Base", "Clean"],
        "Clean": [],
        "Base": ["Clean"],
        "Outside": ["Clean"],
    }
    assert papers.reverse_closure(graph, {"Base"}) == {
        "Base": [],
        "One": ["Base"],
        "Two": ["Base"],
        "Top": ["One", "Two"],
    }
    with pytest.raises(CycleError):
        papers.reverse_closure({"One": ["Two"], "Two": ["One"]}, {"One"})


def test_archive_keeps_three_unmodified_expressions_for_lean_to_compare():
    source, names = papers.compatibility_source()
    assert len(names) == 3
    for name in names:
        ident = name.rsplit("unchanged_", 1)[-1]
        assert f": @{ident} = @archived_{ident} := rfl" in source
        assert f"#print axioms {name}" in source


def test_recorded_query_masks_cannot_discard_a_historical_axiom():
    scope = {"axiomDependencies": {"Model.proof": ["propext"]}}
    source, names = papers.compatibility_source()
    run = dict(leanCapMiB=2048, seconds=1, warnings=0, peakWorkingSetBytes=None)
    measurements = {
        "modules": {"Model": run},
        "audit": run,
        "sharing": {
            "run": run,
            "definitionalEqualities": names,
            "axioms": {n: [] for n in names},
            "generatedSourceSha256Lf": papers.sha256(source.encode()).hexdigest(),
        },
    }
    decl = {"Model.proof": "lean/Model.lean"}
    record = papers.summary(
        ["Model"], decl, scope, {"Model.proof": ["propext"]}, measurements
    )
    papers.check_recorded(["Model"], decl, scope, record)
    with pytest.raises(ValueError, match="Changed axioms"):
        papers.check_recorded(["Model"], decl, scope, {**record, "axiomCodes": "0"})

    measurements["sharing"]["axioms"][names[0]] = ["unapproved"]
    with pytest.raises(ValueError, match="compatibility proof dependencies"):
        papers.check_recorded(["Model"], decl, scope, record)


def test_curve_evidence_rejects_modified_orders_and_candidate_sets():
    records = {
        name: json.loads((papers.BENCH / f"{name}.json").read_bytes())
        for name in (*curves.HOSTS, *curves.PROOFS[-2:])
    }
    assert curves.check_edges(records)["uniqueCurvesRecounted"] == 7
    changed = copy.deepcopy(records)
    changed["schoof-host-routes"]["cases"][0]["python"]["odd"]["order"] = "0"
    with pytest.raises(ValueError, match="Classical result differs"):
        curves.check_edges(changed)
    changed = copy.deepcopy(records)
    first = changed["sea-host-routes"]["cases"][0]["result"]
    first["observations"][0]["candidates"] = []
    with pytest.raises(ValueError, match="excludes the trace"):
        curves.check_edges(changed)


def test_edition_checks_are_local_and_digest_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(papers, "ROOT", tmp_path)
    sample = tmp_path / "edition"
    content = b"edition\r\n"
    sample.write_bytes(content)
    rows = {"first": {"path": "edition", "sha256": papers.sha256(content).hexdigest()}}
    assert papers.check_edition_bytes(rows) == 1
    sample.write_bytes(b"edition\n")
    with pytest.raises(ValueError, match="Edition changed"):
        papers.check_edition_bytes(rows)
    rows["first"]["path"] = "../edition"
    with pytest.raises(ValueError, match="Missing local edition"):
        papers.check_edition_bytes(rows)


def test_import_only_programs_allow_exact_query_addition_only(monkeypatch):
    edit = b""

    def read(_command, ref):
        files = {
            f"lean/Audit{k}.lean": (k, names)
            for k, names in curves.PROGRAM_AUDITS.items()
        }
        rev, path = ref.split(":", 1)
        module, names = files[path]
        old = f"import {module}\n".encode()
        if rev == curves.PRE_QUERY_COMMIT:
            return old
        queries = "".join(f"#print axioms Cryptopals.{module}.{n}\n" for n in names)
        return old + b"\n" + queries.encode() + edit

    monkeypatch.setattr(curves, "git", read)
    history = curves.check_program_audits()
    assert len(history) == 2
    edit = b"example : True := trivial\n"
    with pytest.raises(ValueError, match="Unexpected edit"):
        curves.check_program_audits()


def test_sea_replay_requires_identical_query_outputs():
    path = "docs/benchmarks/sea-axiom-query-coverage.json"
    baseline = curves.normalize_lf(
        curves.git("show", curves.QUERY_BASELINE + ":" + path)
    )
    replay = json.loads((papers.ROOT / path).read_bytes())
    curves.compare_query_replays(baseline, replay)
    changed = copy.deepcopy(replay)
    names = changed["queries"]["WitnessPrime"]["axioms"]
    last = next(reversed(names))
    assert last.endswith("'")
    names[last] = [] if names[last] else ["propext"]
    with pytest.raises(ValueError, match="Different SEA query"):
        curves.compare_query_replays(baseline, changed)
    changed = copy.deepcopy(replay)
    del changed["queries"]["WitnessPrime"]
    with pytest.raises(ValueError, match="inventory"):
        curves.compare_query_replays(baseline, changed)
    changed = copy.deepcopy(replay)
    changed["sourceSha256LF"]["scripts/check_proofs.py"] = "0" * 64
    with pytest.raises(ValueError, match="inputs"):
        curves.compare_query_replays(baseline, changed)


def test_capacity_refresh_cannot_substitute_a_different_result():
    path = "docs/benchmarks/sea-cumulative-matching59-proofs.json"
    previous = json.loads(curves.git("show", curves.QUERY_BASELINE + ":" + path))
    current = json.loads((papers.ROOT / path).read_bytes())
    curves.verify_capacity_refresh(previous, current)
    for field in ("nativeResult", "sourceSha256LF", "freshCompile"):
        with pytest.raises(ValueError, match="beyond the two"):
            curves.verify_capacity_refresh(previous, current | {field: {}})
    current["hostSourceSha256LF"]["scripts/check_lean_components.py"] = "0" * 64
    with pytest.raises(ValueError, match="beyond the two"):
        curves.verify_capacity_refresh(previous, current)
