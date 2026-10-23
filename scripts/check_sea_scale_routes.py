"""Check the proved full-kernel scaling law in both actual host programs."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from time import monotonic

from _common import ROOT, build_csharp_harness, entrypoint, modern_csharp_sources

HARNESS = """using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
using var input=JsonDocument.Parse(File.ReadAllText(args[0]));
foreach(var item in input.RootElement.EnumerateArray()) {
    BigInteger Read(string name)=>BigInteger.Parse(item.GetProperty(name).GetString()!);
    var p=Read("p"); var a=Read("a"); var b=Read("b");
    var targetA=Read("targetA"); var targetB=Read("targetB");
    var sum=Read("sum"); var q=Read("q");
    int ell=item.GetProperty("ell").GetInt32();
    var original=SeaElkies.KernelFromIsogenousCurve(ell,a,b,targetA,targetB,sum,p);
    var scaled=SeaElkies.KernelFromIsogenousCurve(ell,
        q*q*a,q*q*q*b,q*q*targetA,q*q*q*targetB,q*sum,p);
    Console.WriteLine(JsonSerializer.Serialize(new {
        original=original.Select(n=>n.ToString()).ToArray(),
        scaled=scaled.Select(n=>n.ToString()).ToArray()
    }));
}
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.elliptic_curve import FIELD
    from Python.Set8.number_theory import pow_mod_manual
    from Python.Set8.prime_field import legendre_manual
    from Python.Set8.sea_elkies import kernel_from_isogenous_curve

    started = monotonic()
    sources = [
        Path(__file__),
        ROOT / "scripts/_common.py",
        ROOT / "Python/Set5/arithmetic.py",
        *sorted((ROOT / "Python/Set8").glob("*.py")),
        *modern_csharp_sources(),
    ]
    hashes = {
        path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
        for path in sources
    }
    cases = []
    nonsquares = {}
    for p in (101, 1009, FIELD):
        nonsquare = next(x for x in range(2, 100) if legendre_manual(x, p) == -1)
        nonsquares[str(p)] = nonsquare
        for ell in (3, 5, 7, 11, 13, 17, 19):
            for a, b, target_a, target_b, coordinate_sum in (
                (2, 3, 17, 29, 7),
                (0, 1, 0, 4, 0),
                (1, 0, 9, 0, -4),
                (0, 0, 0, 0, 0),
            ):
                for q in sorted({0, 1, 2, p - 1, nonsquare}):
                    cases.append(
                        dict(
                            p=str(p),
                            ell=ell,
                            a=str(a),
                            b=str(b),
                            targetA=str(target_a),
                            targetB=str(target_b),
                            sum=str(coordinate_sum),
                            q=str(q),
                        )
                    )

    assembly, environment = build_csharp_harness("sea-kernel-scale", HARNESS)
    case_file = assembly.parents[3] / "cases.json"
    case_file.write_text(json.dumps(cases), encoding="utf-8")
    result = subprocess.run(
        ["dotnet", str(assembly), str(case_file)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == len(cases)

    def evaluate(coefficients, x, p):
        value = 0
        for coefficient in reversed(coefficients):
            value = (value * x + coefficient) % p
        return value

    checks = []
    for case, row in zip(cases, rows, strict=True):
        p, ell, a, b, target_a, target_b, coordinate_sum, q = (
            int(case[key])
            for key in ("p", "ell", "a", "b", "targetA", "targetB", "sum", "q")
        )
        original = kernel_from_isogenous_curve(
            ell, a, b, target_a, target_b, coordinate_sum, p
        )
        scaled = kernel_from_isogenous_curve(
            ell,
            q * q * a,
            q * q * q * b,
            q * q * target_a,
            q * q * q * target_b,
            q * coordinate_sum,
            p,
        )
        assert original == tuple(map(int, row["original"])), case
        assert scaled == tuple(map(int, row["scaled"])), case
        d = (ell - 1) // 2
        assert scaled == tuple(
            pow_mod_manual(q, d - degree, p) * coefficient % p
            for degree, coefficient in enumerate(original)
        ), case
        for x in (0, 1, 2, 17):
            assert evaluate(scaled, q * x, p) == (
                pow_mod_manual(q, d, p) * evaluate(original, x, p) % p
            ), (case, x)
        checks.append(
            {**case, "kernelSha256": sha256(json.dumps(row).encode()).hexdigest()}
        )

    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in hashes.items()
    ), "Sources changed during validation"
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "scope": (
            "Actual Python/C# full-kernel coefficient and substitution scaling "
            "parity; regression, not a geometry proof"
        ),
        "sourceSha256": hashes,
        "testedAssemblySha256": sha256(assembly.read_bytes()).hexdigest(),
        "wallSeconds": round(monotonic() - started, 3),
        "nonsquareScales": nonsquares,
        "cases": checks,
    }
    for folder in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "sea-kernel-scale-parity.json").write_text(
            json.dumps(report, indent=2) + "\n",
            encoding="utf-8",
        )
    print(
        f"PASS: {len(cases)} paired full-kernel scaling cases, "
        "including nonsquare and zero scales"
    )


if __name__ == "__main__":
    entrypoint(main)
