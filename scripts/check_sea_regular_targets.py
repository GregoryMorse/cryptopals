"""Check regular signed targets, exceptional roots and source scaling in both hosts."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic

from _common import ROOT, build_csharp_harness, entrypoint, modern_csharp_sources

HARNESS = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
using var input=JsonDocument.Parse(File.ReadAllText(args[0]));
var relations=new Dictionary<(BigInteger,int,bool),EtaModular.Relation>();
foreach(var item in input.RootElement.EnumerateArray()) {
    BigInteger Read(string name)=>BigInteger.Parse(item.GetProperty(name).GetString()!);
    var p=Read("p"); var a=Read("a"); var b=Read("b"); var g=Read("g");
    int ell=item.GetProperty("ell").GetInt32(); bool integer=item.GetProperty("integer").GetBoolean();
    var key=(p,ell,integer);
    if(!relations.TryGetValue(key,out var relation)) {
        relation=EtaModular.Generate(ell,integer?null:p); relations.Add(key,relation);
    }
    try {
        var target=SeaRegular.Proposal(a,b,p,relation,g);
        var kernel=SeaElkies.KernelFromIsogenousCurve(ell,a,b,target.A,target.B,target.Sum,p);
        Console.WriteLine(JsonSerializer.Serialize(new {
            target=new[]{target.A.ToString(),target.B.ToString(),target.Sum.ToString()},
            kernel=kernel.Select(n=>n.ToString()).ToArray()
        }));
    } catch(ArgumentException) { Console.WriteLine("null"); }
      catch(DivideByZeroException) { Console.WriteLine("null"); }
}
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.elliptic_curve import FIELD
    from Python.Set8.eta_modular import eta_modular_relation
    from Python.Set8.number_theory import inverse
    from Python.Set8.sea_elkies import (
        _isogenous_curves, _partial, checked_kernel_eigenvalue,
        elkies_trace_residue, kernel_divides_division_polynomial,
        kernel_from_isogenous_curve, velu_target_from_kernel,
    )
    from Python.Set8.sea_regular import regular_proposal

    started = monotonic()
    sources = [
        ROOT / "scripts/check_sea_regular_targets.py", ROOT / "scripts/_common.py",
        ROOT / "Python/Set5/arithmetic.py", *sorted((ROOT / "Python/Set8").glob("*.py")),
        *modern_csharp_sources(),
    ]
    pins = {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in sources}
    relations = {}

    def relation(p, ell, integer):
        key = p, ell, integer
        if key not in relations:
            relations[key] = eta_modular_relation(ell, modulus=None if integer else p)
        return relations[key]

    cases = []
    for p in (101, 103, 107, 211):
        for ell in (3, 5, 7, 11, 13):
            for integer in (False, True):
                r = relation(p, ell, integer)
                for a, b in ((2, 3), (3, 12), (2, 4), (1, 1)):
                    disc = (4*a**3+27*b*b) % p
                    if not disc:
                        continue
                    j = 6912*a**3*inverse(disc, p) % p
                    if j in (0, 1728 % p):
                        continue
                    for g in range(1, p):
                        if _partial(r, g, j, p, 0, 0) or not g*_partial(r, g, j, p, 1, 0) % p:
                            continue
                        for q in (1, 2, p-1):
                            cases.append((p, ell, integer, q*q*a % p, q*q*q*b % p, g))
    for p in (2**31-1, FIELD):
        for ell in (3, 5, 7):
            for integer in (False, True):
                recovered = elkies_trace_residue(2, 3, p, ell, integer_relation=integer)
                if recovered is not None:
                    for q in (1, 2, p-1):
                        cases.append((p, ell, integer, q*q*2 % p, q*q*q*3 % p, recovered.modular_root))
    for p in (101, 103):
        for a, b, g in ((0, 1, 1), (1, 0, 1), (2, 3, 0), (0, 0, 1)):
            cases.append((p, 3, False, a, b, g))

    assembly, environment = build_csharp_harness("sea-regular-targets", HARNESS)
    case_file = assembly.parents[3] / "cases.json"
    case_file.write_text(json.dumps([
        {"p": str(p), "ell": ell, "integer": integer, "a": str(a), "b": str(b), "g": str(g)}
        for p, ell, integer, a, b, g in cases
    ]), encoding="utf-8")
    result = subprocess.run(["dotnet", str(assembly), str(case_file)], cwd=ROOT,
                            env=environment, capture_output=True, text=True, encoding="utf-8", check=True)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == len(cases)
    accepted = rejected = zero_dj = reference = extension = 0
    transcript = []
    for case, row in zip(cases, rows, strict=True):
        p, ell, integer, a, b, g = case
        r = relation(p, ell, integer)
        try:
            target = regular_proposal(a, b, p, r, g)
        except (ArithmeticError, ValueError):
            assert row is None, case
            rejected += 1
            transcript.append([*case, None])
            continue
        assert row is not None and tuple(map(int, row["target"])) == target, case
        kernel = kernel_from_isogenous_curve(ell, a, b, *target, p)
        assert tuple(map(int, row["kernel"])) == kernel, case
        assert velu_target_from_kernel(a, b, kernel, p) == target, case
        assert kernel_divides_division_polynomial(a, b, p, ell, kernel), case
        scalar = checked_kernel_eigenvalue(a, b, p, ell, kernel)
        assert scalar is not None and scalar % ell, case
        if p < 1000:
            cardinality = 1 + sum(1 for x in range(p) for y in range(p)
                                  if (y*y-x*x*x-a*x-b) % p == 0)
            assert (p+1-cardinality-scalar-p*inverse(scalar, ell)) % ell == 0, case
        disc = (4*a**3+27*b*b) % p
        assert (4*target[0]**3+27*target[1]**2-disc*pow(g, 12//r.s, p)) % p == 0, case
        j = 6912*a**3*inverse(disc, p) % p
        zero_dj += j*_partial(r, g, j, p, 0, 1) % p == 0
        try:
            old = tuple(_isogenous_curves(a, b, p, r, g))
        except (ArithmeticError, ValueError):
            old = ()
        if old:
            assert target in old, case
            reference += 1
        else:
            extension += 1
        accepted += 1
        transcript.append([*case, list(target), list(kernel), scalar])
    assert accepted and rejected == 8 and zero_dj, (accepted, rejected, zero_dj)
    assert all(sha256((ROOT / name).read_bytes()).hexdigest() == pin for name, pin in pins.items())
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
        "scope": "Independent Python/C# regular signed targets; actual eta roots, kernels, signs and manual eigenvalues",
        "cases": len(cases), "accepted": accepted, "rejected": rejected,
        "zeroJPartial": zero_dj, "referenceAgreement": reference, "extendedDomain": extension,
        "elapsedSeconds": round(monotonic()-started, 3), "sourceSha256": pins,
        "testedAssemblySha256": sha256(assembly.read_bytes()).hexdigest(),
        "transcriptSha256": sha256(json.dumps(transcript, separators=(",", ":")).encode()).hexdigest(),
    }
    (ROOT / "docs/benchmarks/sea-regular-target-host-routes.json").write_text(
        json.dumps(report, indent=2)+"\n", encoding="utf-8")
    print(f"PASS: {len(cases)} cases; {zero_dj} zero-dj targets; {rejected} explicit rejections")


if __name__ == "__main__":
    entrypoint(main)
