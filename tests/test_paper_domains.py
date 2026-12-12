"""Exercise the individual paper review and its binding to checked declarations."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_paper_domains as review  # noqa: E402

SCOPE = {
    "rows": [
        {"paperId": "P1", "title": "First", "resultBundleIds": ["P1.1", "P1.2"]},
        {"paperId": "P30a", "title": "Second", "resultBundleIds": ["P30a-01"]},
    ]
}
TEXT = """## P1 First
| P1.1 | One case. | [`test`](../lean/A.lean#L2) |
| P1.2 | Another case. | [`second`](../lean/A.lean#L3) |
## P30a Second
| P30a-01 | Third case. | [`other`](../lean/B.lean#L1) |
"""
ENTRY = {
    "name": "A.test",
    "source": "lean/A.lean",
    "exactDeclaration": "theorem test : True := by\r\n  trivial",
}
SOURCE = "namespace A\ntheorem test : True := by\n  trivial\nend A\n"


def test_whole_review_matches_checked_receipt():
    result, evidence = review.check()
    assert result == json.loads(review.RECEIPT.read_bytes())
    assert len(evidence) == 256
    assert len(result["editionLevelOnly"]) == 19
    assert result["genericCostFields"] == 82
    assert result["identicalDomainAndLawFields"] == 62
    assert not result["primaryAttributionsVerifiedByThisCheck"]
    assert not result["completeF22"]
    assert evidence["P13.4"]["anchor"][0] == "completed_trace_recovers"
    assert evidence["P18-6"]["anchor"][0] == "failure_subset"
    assert evidence["P21-11"]["anchor"][0] == "conditional_finish_failure_128"
    assert evidence["P32-04"]["anchor"][0] == "local_exponent_transfer"
    assert evidence["P41-15"]["anchor"][0] == "streaming_whole_failure_bound"


@pytest.mark.parametrize(
    "bad",
    [
        TEXT.split("## P30a")[0],
        TEXT.replace("P1.2", "P1.1"),
        TEXT.replace("Another case.", "One case."),
        TEXT.replace("P30a-01", "P30a-02"),
        TEXT.replace("## P1 First", "## P30a Second"),
        TEXT.replace("L2", "L0"),
        TEXT.replace("A.lean", "../A.lean"),
        TEXT + TEXT,
    ],
)
def test_bad_row_inventory_rejected(bad):
    with pytest.raises(ValueError):
        review.read_review(bad, SCOPE)


def test_wrong_clause_anchor_rejected():
    notes = review.read_review(TEXT, SCOPE)
    clause = {"id": "P1.1", "exactDeclarations": [ENTRY]}
    for cid in ("P1.2", "P30a-01"):
        with pytest.raises(ValueError, match="Wrong theorem link"):
            review.link_clause(clause, notes[cid][1], lambda _: SOURCE, set())


def test_changed_proof_requires_registered_name_and_exact_statement():
    changed = {"A.test"}
    revised = SOURCE.replace("trivial", "exact True.intro")
    assert review.locate(ENTRY, SOURCE, set()) == ("test", "lean/A.lean", 2)
    assert review.locate(ENTRY, revised, changed) == ("test", "lean/A.lean", 2)
    with pytest.raises(ValueError, match="ambiguous"):
        review.locate(ENTRY, revised, set())
    with pytest.raises(ValueError, match="ambiguous"):
        review.locate(ENTRY, revised.replace(": True", ": False"), changed)
    with pytest.raises(ValueError, match="Stale"):
        review.locate(ENTRY, SOURCE, changed)
    with pytest.raises(ValueError, match="ambiguous"):
        review.locate(ENTRY, SOURCE * 2, set())
    with pytest.raises(ValueError, match="Header"):
        review.locate({**ENTRY, "name": "A.tes"}, SOURCE, set())


def test_optimized_python_cannot_skip_archival_checks():
    process = subprocess.run(
        [
            sys.executable,
            "-O",
            str(review.ROOT / "scripts/check_paper_clause_coverage.py"),
            "verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert process.returncode != 0
    assert "requires Python assertions" in process.stderr


def test_changed_dependency_requires_a_new_comparison(monkeypatch, tmp_path):
    path = "lean/SupportingDefinition.lean"
    tree = {path: "a" * 40}
    monkeypatch.setattr(review, "ROOT", tmp_path)
    monkeypatch.setattr(review.updates, "committed_lean_files", lambda _: tree)
    monkeypatch.setattr(
        review.updates,
        "git_sources",
        lambda paths, pins: [(path, b"def value := 5\n")],
    )
    plan = {"scopeSourceBlobsSha256": review.updates.fingerprint(tree)}
    (tmp_path / "lean").mkdir()
    (tmp_path / path).write_bytes(b"def value := 5\r\n")
    review.check_sources([path], plan)
    (tmp_path / path).write_bytes(b"def value := 6\n")
    with pytest.raises(ValueError, match="working tree"):
        review.check_sources([path], plan)
    tree[path] = "b" * 40
    with pytest.raises(ValueError, match="Lean inputs changed"):
        review.check_sources([path], plan)
