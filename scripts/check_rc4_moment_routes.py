"""Compare exact RC4 score-moment checks; saved-run fitting is diagnostic."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, build_csharp_harness, entrypoint

HARNESS = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set7;
using var input = JsonDocument.Parse(File.ReadAllText(args[0]));
foreach(var item in input.RootElement.GetProperty("weights").EnumerateArray()) {
    BigInteger a=BigInteger.Parse(item[0].GetString()!);
    BigInteger b=BigInteger.Parse(item[1].GetString()!);
    Console.WriteLine(JsonSerializer.Serialize(new {
        weight=Rc4ScoreMoments.UpperRootRatioWeight(a,b).ToString()
    }));
}
foreach(var item in input.RootElement.GetProperty("cases").EnumerateArray()) {
    long[] row=item.GetProperty("histogram").EnumerateArray()
        .Select(x=>long.Parse(x.GetString()!)).ToArray();
    int position=item.GetProperty("position").GetInt32();
    var result=item.GetProperty("total").GetBoolean()
        ? Rc4ScoreMoments.CheckTotalRow(row,position)
        : Rc4ScoreMoments.CheckRow(row,position);
    Console.WriteLine(JsonSerializer.Serialize(new {
        samples=result.Samples.ToString(),
        observedGuardPassed=result.ObservedGuardPassed,
        sampleBudgetMet=result.SampleBudgetMet,
        totalCalibration=result.TotalCalibration,
        checks=result.Checks.Select(c=>new {
            shift=c.Shift,sum=c.WeightedSum.ToString(),squares=c.WeightedSquareSum.ToString(),
            range=c.RangePassed,mean=c.MeanPassed,variance=c.VariancePassed
        })
    }));
}
foreach(var item in input.RootElement.GetProperty("empiricalCases").EnumerateArray()) {
    long[] row=item.GetProperty("histogram").EnumerateArray()
        .Select(x=>long.Parse(x.GetString()!)).ToArray();
    int position=item.GetProperty("position").GetInt32();
    var result=Rc4ScoreMoments.CheckEmpiricalInteriorRow(row,position);
    Console.WriteLine(JsonSerializer.Serialize(new {
        samples=result.Samples.ToString(),
        observedGuardPassed=result.ObservedGuardPassed,
        sampleBudgetMet=result.SampleBudgetMet,
        checks=result.Checks.Select(c=>new {
            shift=c.Shift,sum=c.WeightedSum.ToString(),squares=c.WeightedSquareSum.ToString(),
            range=c.RangePassed,mean=c.MeanPassed,variance=c.VariancePassed
        })
    }));
}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--saved-run", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    from Python.Set7.rc4_moments import (
        check_empirical_interior_row,
        check_row,
        check_total_row,
        row_summary,
        upper_root_ratio_weight,
    )
    from Python.Set7.Solution7_56 import COOKIE, reference_counts

    cases = []
    for position, reference in enumerate(reference_counts()):
        for name, histogram in [
            ("reference-self-fit", reference),
            ("flat-law", (1 << 36,) * 256),
            ("wrong-xor-shift", tuple(reference[value ^ 1] for value in range(256))),
        ]:
            cases.append((name, position, histogram))
    saved_hash = None
    if args.saved_run:
        # Validate the entire artifact before using the known-fixture diagnostic.
        from audit_rc4_reference_run import audit

        audit(args.saved_run)
        raw = args.saved_run.read_bytes()
        saved_hash = sha256(raw).hexdigest()
        state = json.loads(raw)
        for position, key in enumerate(["Z16", "Z32"]):
            pooled = [0] * 256
            for index, row in enumerate(state[key]):
                for value, count in enumerate(row):
                    pooled[value ^ COOKIE[index + 16 * position]] += count
            cases.append(("saved-known-fixture-diagnostic", position, tuple(pooled)))
    cases = [
        (name, position, histogram, total)
        for name, position, histogram in cases
        for total in (False, True)
    ]
    empirical_cases = [
        (name, position, histogram)
        for position, reference in enumerate(reference_counts())
        for name, histogram in [
            ("reference-paper-table", reference),
            ("flat-law", (1 << 31,) * 256),
            ("short-sample", (1,) * 256),
        ]
    ]
    weights = [(1, 2), (2, 1), (1, 1), (137, 143), (143, 137)]
    folder = ROOT / "outputs/research/rc4-moment-parity"
    folder.mkdir(parents=True, exist_ok=True)
    payload = folder / "input.json"
    payload.write_text(
        json.dumps(
            {
                "weights": [[str(a), str(b)] for a, b in weights],
                "cases": [
                    {
                        "position": position,
                        "histogram": list(map(str, histogram)),
                        "total": total,
                    }
                    for _, position, histogram, total in cases
                ],
                "empiricalCases": [
                    {"position": position, "histogram": list(map(str, histogram))}
                    for _, position, histogram in empirical_cases
                ],
            }
        ),
        encoding="utf-8",
    )
    runner = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    prior_runner = sha256(runner.read_bytes()).hexdigest() if runner.exists() else None
    assembly, environment = build_csharp_harness("rc4-moment-harness", HARNESS)
    data_directory = assembly.parent / "data"
    data_directory.mkdir(exist_ok=True)
    (data_directory / "rc4_reference_z16_z32.tsv").write_bytes(
        (ROOT / "data/rc4_reference_z16_z32.tsv").read_bytes()
    )
    result = subprocess.run(
        ["dotnet", str(assembly), str(payload)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == len(weights) + len(cases) + len(empirical_cases)
    for (a, b), actual in zip(weights, lines[: len(weights)], strict=True):
        assert int(actual["weight"]) == upper_root_ratio_weight(a, b)
    summaries = []
    for (name, position, histogram, total), actual in zip(
        cases, lines[len(weights) : len(weights) + len(cases)], strict=True
    ):
        expected = (check_total_row if total else check_row)(histogram, position)
        assert int(actual["samples"]) == expected.samples
        assert actual["observedGuardPassed"] == expected.observed_guard_passed
        assert actual["sampleBudgetMet"] == expected.sample_budget_met
        assert actual["totalCalibration"] == total
        assert len(actual["checks"]) == 255
        for pair, check in zip(actual["checks"], expected.checks, strict=True):
            assert (
                pair["shift"],
                int(pair["sum"]),
                int(pair["squares"]),
                pair["range"],
                pair["mean"],
                pair["variance"],
            ) == (
                check.shift,
                check.weighted_sum,
                check.weighted_square_sum,
                check.range_passed,
                check.mean_passed,
                check.variance_passed,
            )
        summaries.append({"case": name, **row_summary(expected)})
    empirical_summaries = []
    for (name, position, histogram), actual in zip(
        empirical_cases, lines[len(weights) + len(cases) :], strict=True
    ):
        expected = check_empirical_interior_row(histogram, position)
        assert int(actual["samples"]) == expected.samples
        assert actual["observedGuardPassed"] == expected.observed_guard_passed
        assert actual["sampleBudgetMet"] == expected.sample_budget_met
        assert len(actual["checks"]) == 255
        for pair, check in zip(actual["checks"], expected.checks, strict=True):
            assert (
                pair["shift"], int(pair["sum"]), int(pair["squares"]),
                pair["range"], pair["mean"], pair["variance"],
            ) == (
                check.shift, check.weighted_sum, check.weighted_square_sum,
                check.range_passed, check.mean_passed, check.variance_passed,
            )
        empirical_summaries.append({
            "case": name,
            "position": "z16" if position == 0 else "z32",
            "samples": expected.samples,
            "observedGuardPassed": expected.observed_guard_passed,
            "sampleBudgetMet": expected.sample_budget_met,
            "failedShifts": [check.shift for check in expected.checks if not check.passed],
        })
    assert (
        prior_runner is None or sha256(runner.read_bytes()).hexdigest() == prior_runner
    )
    sources = [
        "Python/Set7/rc4_moments.py",
        "CSharp/Set7/Rc4ScoreMoments.cs",
        "scripts/check_rc4_moment_routes.py",
        "data/rc4_reference_z16_z32.tsv",
    ]
    record = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "scope": (
            "Exact cross-language arithmetic and observed guards; "
            "no new calibration experiment"
        ),
        "pairedCases": len(cases),
        "pairedShiftChecks": 255 * len(cases),
        "empiricalInteriorPairedCases": len(empirical_cases),
        "empiricalInteriorPairedShiftChecks": 255 * len(empirical_cases),
        "freshIndependentEmpiricalInteriorFalseCertificationBoundUnderIid": "2^-130",
        "paperTableCanCertifyItself": False,
        "empiricalInteriorCases": empirical_summaries,
        "signedCeilingCases": len(weights),
        "savedFixtureSha256": saved_hash,
        "sourceSha256": {
            name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources
        },
        "testedHarnessSha256": sha256(assembly.read_bytes()).hexdigest(),
        "unconditionalFailureBoundCertified": False,
        "cases": summaries,
    }
    for directory in [ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"]:
        (directory / "rc4-score-moment-routes.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"PASS: {len(cases) + len(empirical_cases)} paired cases / "
        f"{255 * (len(cases) + len(empirical_cases))} exact shift checks; "
        "the fitted paper table is diagnostic, not independent validation"
    )


if __name__ == "__main__":
    entrypoint(main)
