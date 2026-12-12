"""Cross-check the arithmetic and the evidence boundary of the edge replay."""

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_curve_edge_orders as edge  # noqa: E402
import check_curve_scope_snapshot as snapshot  # noqa: E402


def test_point_count_statements_are_closed_and_complete():
    source = edge.LEAN_FILE.read_text(encoding="utf-8")
    names = json.loads(edge.PROOF.read_bytes())["theorems"]
    curves = edge.certified_orders()
    assert len(curves) == 8
    assert curves[2147483647, 2, 3] == (2147477024, edge.PREFIX + "order_mersenne31")
    for replacement in [
        "theorem order_7 (h : False) :",
        "-- theorem order_7 :",
        "theorem order_7_unknown :",
    ]:
        with pytest.raises(ValueError, match="eight distinct"):
            edge.equations(source.replace("theorem order_7 :", replacement), names)


def test_native_request_omits_witness_and_expected_result():
    curves = edge.certified_orders()
    jobs = list(edge.cases(curves))
    assert len(jobs) == len(set(jobs)) == 144
    assert sum(job.certified for job in jobs) == 32
    assert sum(job.budget == 0 for job in jobs) == 32
    for job in jobs:
        assert set(job.request()) == {
            "Field",
            "A",
            "B",
            "Route",
            "Manual",
            "Integer",
            "Certified",
            "Budget",
        }
    for p, a, b in curves:
        routes = [job for job in jobs if (job.field, job.a, job.b) == (p, a, b)]
        assert len(routes) == 18
        for route in ("default", "odd", "elementary", "sea"):
            assert {j.manual for j in routes if j.route == route} == {True, False}


def test_paired_agreement_cannot_certify_a_wrong_order_or_residue():
    job = edge.Job(7, 1, 1, "odd", True)
    row = edge.execute_python(job)
    expected = edge.certified_orders()[7, 1, 1][0]
    assert edge.compare(job, expected, row, row) == edge.digest(row)
    bad = dict(row, order=6, trace=2)
    with pytest.raises(ValueError, match="Native transcript mismatch"):
        edge.compare(job, expected, bad, row)
    with pytest.raises(ValueError, match="Lean equation"):
        edge.compare(job, expected, bad, bad)
    bad = copy.deepcopy(row)
    bad["residues"][0][1] += 1
    with pytest.raises(ValueError, match="Wrong residue"):
        edge.compare(job, expected, bad, bad)


def test_matching_budget_and_metadata():
    job = edge.Job(101, 2, 3, "sea", True, budget=0)
    row = edge.execute_python(job)
    expected = edge.certified_orders()[101, 2, 3][0]
    edge.compare(job, expected, row, row)
    for field, value, message in [
        ("modulus", 1, "Invalid modulus"),
        ("matching_work", 1, "Unexpected point match"),
        ("point_attempts", 1, "Unexpected point match"),
    ]:
        bad = dict(row, **{field: value})
        with pytest.raises(ValueError, match=message):
            edge.compare(job, expected, bad, bad)


def test_archived_evidence_covers_every_execution():
    record = json.loads(edge.REPORT.read_bytes())
    curves = edge.certified_orders()
    summary = snapshot.check_order_comparison(record, curves)
    assert summary["provedCurves"] == 8
    assert summary["casesPerHost"] == 144
    assert summary["cardinalities"][-1]["trace"] == 6624
    for key in ("casesSha256", "proofSha256Lf", "certifiedSeaRechecksPerHost"):
        with pytest.raises(ValueError):
            snapshot.check_order_comparison(dict(record, **{key: 0}), curves)
    record["pairedTranscriptSha256"].pop()
    with pytest.raises(ValueError, match="Incomplete paired comparison"):
        snapshot.check_order_comparison(record, curves)


def test_correct_trace_relation_alone_is_insufficient():
    receipts = {
        name: json.loads((edge.BENCH / f"{name}.json").read_bytes())
        for name in (*snapshot.HOSTS, *snapshot.PROOFS[-2:])
    }
    sea = receipts["sea-host-routes"]["cases"]
    row = next(r["result"] for r in sea if r["case"]["p"] == "2147483647")
    row["order"] -= 1
    row["trace"] += 1
    with pytest.raises(ValueError, match="SEA order differs from Lean"):
        snapshot.check_edges(receipts)
