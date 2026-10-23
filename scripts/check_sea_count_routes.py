"""Independent full SEA executions; published orders only validate outputs."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic

from _common import ROOT, build_csharp_harness, entrypoint, modern_csharp_sources

HARNESS = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
bool exhausted=false;
try { PrimeField.SquareRootManual(4,17,0); }
catch(SquareRootSearchExhausted) { exhausted=true; }
if(!exhausted || PrimeField.SquareRootManual(3,17,0) is not null)
    throw new ArithmeticException("Square-root exhaustion was misclassified.");
using var input=JsonDocument.Parse(File.ReadAllText(args[0]));
foreach(var item in input.RootElement.EnumerateArray()) {
    BigInteger p=BigInteger.Parse(item.GetProperty("p").GetString()!);
    BigInteger a=BigInteger.Parse(item.GetProperty("a").GetString()!);
    BigInteger b=BigInteger.Parse(item.GetProperty("b").GetString()!);
    bool integer=item.GetProperty("integer").GetBoolean();
    int? budget=item.TryGetProperty("budget",out var cap) ? cap.GetInt32() : null;
    Console.Error.WriteLine($"C# full SEA: p={p}, b={b}, integer={integer}");
    var r=SeaPointCount.Count(a,b,p,integer,budget,verifyObservations:false);
    Console.WriteLine(JsonSerializer.Serialize(new {
        field=r.Field.ToString(),a=r.A.ToString(),b=r.B.ToString(),
        order=r.Order.ToString(),trace=r.Trace.ToString(),modulus=r.Modulus.ToString(),
        observations=r.Observations.Select(o=>new {
            ell=o.Ell,method=o.Method,candidates=o.Candidates,
            projective_order=o.ProjectiveOrder,diagnostic=o.Diagnostic
        }),
        ordinary_witness=r.OrdinaryWitness is null ? null :
            new[]{r.OrdinaryWitness.Value.Ell,r.OrdinaryWitness.Value.Residue},
        schoof_refinements=r.SchoofRefinements,
        schoof_cross_checks=r.SchoofCrossChecks,matching_work=r.MatchingWork,
        point_attempts=r.PointAttempts
    }));
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    from Python.Set8.sea import count_points_sea
    from Python.Set8.Solution8_59 import published_order_certificates

    sources = [
        "scripts/_common.py",
        "scripts/check_sea_count_routes.py",
        *(
            f"Python/Set8/{name}.py"
            for name in (
                "sea",
                "sea_atkin",
                "sea_proposal",
                "sea_regular",
                "sea_elkies",
                "eta_modular",
                "prime_field",
                "schoof",
                "schoof_primes",
                "division_polynomials",
                "elliptic_curve",
                "number_theory",
                "order_certificate",
                "Solution8_59",
            )
        ),
        "Python/Set5/arithmetic.py",
        *(
            str(path.relative_to(ROOT)).replace("\\", "/")
            for path in modern_csharp_sources()
        ),
    ]
    hashes = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources}
    runner = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    frozen = sha256(runner.read_bytes()).hexdigest() if runner.exists() else None
    if args.published:
        curves = [(c.field, c.a, c.b, c.order) for c in published_order_certificates()]
    else:
        curves = []
        for p, a, b in (
            (5, 0, 1),
            (7, 1, 1),
            (11, 1, 1),
            (101, 2, 3),
            (1009, 1, 1),
            (1009, 2, 3),
            (8089, 1, 1),
        ):
            squares = [0] * p
            for y in range(p):
                squares[y * y % p] += 1
            order = 1 + sum(squares[(x**3 + a * x + b) % p] for x in range(p))
            curves.append((p, a, b, order))
        curves.append((2_147_483_647, 2, 3, 2_147_477_024))
    fixtures = [
        ({"p": str(p), "a": str(a), "b": str(b), "integer": integer}, order)
        for p, a, b, order in curves
        for integer in (False, True)
    ]
    if not args.published:
        fixtures.extend(
            ({"p": "1009", "a": "2", "b": "3", "integer": integer, "budget": 0}, 1068)
            for integer in (False, True)
        )
    cases = [case for case, _ in fixtures]
    started = monotonic()
    harness_name = "sea-count-published" if args.published else "sea-count-parity"
    assembly, environment = build_csharp_harness(harness_name, HARNESS)
    path = assembly.parents[3] / "cases.json"
    path.write_text(json.dumps(cases), encoding="utf-8")
    result = subprocess.run(
        ["dotnet", str(assembly), str(path)],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        text=True,
    )
    if result.returncode:
        raise RuntimeError("C# full SEA execution failed")
    csharp = [json.loads(line) for line in result.stdout.splitlines()]
    reports = []
    for (case, expected), actual in zip(fixtures, csharp, strict=True):
        p, a, b = (int(case[key]) for key in ("p", "a", "b"))
        print(f"Python full SEA: p={p}, b={b}, integer={case['integer']}", flush=True)
        run_started = monotonic()
        reference = count_points_sea(
            a,
            b,
            p,
            integer_relation=case["integer"],
            matching_budget=case.get("budget"),
            verify_observations=False,
        )
        for key in ("field", "a", "b", "order", "trace", "modulus"):
            actual[key] = int(actual[key])
        canonical = json.loads(json.dumps(asdict(reference)))
        assert actual == canonical, case
        assert reference.order == expected, case
        if args.published:
            assert {"elkies", "atkin"} <= {o.method for o in reference.observations}, (
                case
            )
        reports.append(
            {
                "case": case,
                "result": canonical,
                "pythonWallSeconds": round(monotonic() - run_started, 2),
            }
        )
        print(f"PASS full count {reference.order}", flush=True)
    assert hashes == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources
    }
    assert frozen == (
        sha256(runner.read_bytes()).hexdigest() if runner.exists() else None
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "scope": (
            "Full SEA host executions, not completed mathematical/source formalization"
        ),
        "sourceSha256": hashes,
        "preservedChallengeRunnerSha256": frozen,
        "wallSeconds": round(monotonic() - started, 2),
        "cases": reports,
    }
    filename = (
        "sea-published-host-routes.json" if args.published else "sea-host-routes.json"
    )
    for folder in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        folder.mkdir(exist_ok=True, parents=True)
        (folder / filename).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"PASS: {2 * len(reports)} complete SEA executions with identical "
        "Python/C# results and control metadata"
    )


if __name__ == "__main__":
    entrypoint(main)
