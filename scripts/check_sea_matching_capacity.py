"""Replay a small curve that charges two distinct SEA matching passes."""

import hashlib
import itertools
import json
import subprocess
import sys
from unittest.mock import patch

from _common import ROOT, build_csharp_harness, entrypoint

HARNESS = r"""
using System.Text.Json;
using Cryptopals.Set8;

var rows = new List<object>();
foreach (string text in args)
foreach (bool integer in new[] {false, true})
foreach (bool verify in new[] {false, true})
foreach (bool ordering in new[] {false, true})
foreach (bool tables in new[] {false, true})
{
    int? budget = text == "default" ? null : int.Parse(text);
    var report = SeaPointCount.Count(1, 1, 97, integerRelation: integer,
        matchingBudget: budget, verifyObservations: verify, manualOrdering: ordering,
        manualTables: tables);
    rows.Add(new { budget, integer, verify, ordering, tables, order = (int)report.Order,
        work = report.MatchingWork, attempts = report.PointAttempts,
        refinements = report.SchoofRefinements,
        crossChecks = report.SchoofCrossChecks });
}
Console.WriteLine(JsonSerializer.Serialize(rows));
"""

# (two-list work, declined) for each reached invocation. At eight the first
# pass declines after spending its budget. Its charge must survive refinement.
PASSES = {
    0: [],
    1: [(0, True), (0, True)],
    4: [(0, True), (4, True)],
    5: [(0, True), (5, False)],
    7: [(0, True), (5, False)],
    8: [(8, True), (5, False)],
    9: [(9, False)],
    2**31 - 1: [(9, False)],
    None: [(9, False)],
}


def main():
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import sea

    receipt = json.loads(
        (ROOT / "docs/benchmarks/sea-cumulative-matching59-proofs.json").read_text(
            encoding="utf-8"
        )
    )
    for path, digest in receipt["hostSourceSha256LF"].items():
        source = (ROOT / path).read_text(encoding="utf-8")
        if hashlib.sha256(source.encode()).hexdigest() != digest:
            raise ValueError(f"{path} differs from the reviewed source")
    order = 1 + sum(
        (y * y - x**3 - x - 1) % 97 == 0 for x in range(97) for y in range(97)
    )
    dll, environment = build_csharp_harness("sea-matching-capacity", HARNESS)
    budgets = ["default" if b is None else str(b) for b in PASSES]
    output = subprocess.check_output(
        ["dotnet", str(dll), *budgets], cwd=ROOT, env=environment, timeout=180
    )
    rows = json.loads(output)
    expected = set(itertools.product(PASSES, *itertools.repeat((False, True), 4)))
    original = sea._two_list_matches
    passes = []

    def observe(*args, **kwargs):
        matches, spent = original(*args, **kwargs)
        passes.append((spent, matches is None))
        return matches, spent

    for row in rows:
        key = tuple(
            row[k] for k in ("budget", "integer", "verify", "ordering", "tables")
        )
        expected.remove(key)
        budget, integer, verify, ordering, tables = key
        charges = [] if verify else PASSES[budget]
        assert row["order"] == order
        assert row["work"] == sum(spent for spent, _ in charges)
        assert row["attempts"] == (0 if verify or budget == 0 else 7)
        if budget == 8 and not verify:
            assert row["work"] == 13 and row["refinements"] == 1
        for manual_group in (False, True):
            passes.clear()
            with patch.object(sea, "_two_list_matches", observe):
                result = sea.count_points_sea(
                    1,
                    1,
                    97,
                    matching_budget=budget,
                    integer_relation=integer,
                    verify_observations=verify,
                    manual_ordering=ordering,
                    manual_tables=tables,
                    manual_group=manual_group,
                )
            assert passes == charges, (key, passes)
            assert result.order == order and result.matching_work == row["work"]
            assert result.point_attempts == row["attempts"]
            assert result.schoof_refinements == row["refinements"]
            assert result.schoof_cross_checks == row["crossChecks"]
    assert not expected
    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    summary = {
        "order": order,
        "csharpCases": len(rows),
        "pythonCases": 2 * len(rows),
        "transcriptSha256": hashlib.sha256(canonical).hexdigest(),
    }
    if summary != receipt["nativeResult"]:
        raise ValueError(f"Native transcript differs from the receipt, got {summary}")
    print(json.dumps(summary))


if __name__ == "__main__":
    entrypoint(main)
