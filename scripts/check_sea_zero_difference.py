"""Check the nonlinear-in-j zero-derivative SEA regression in both hosts."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, build_csharp_harness, entrypoint

HARNESS = r"""using System.Numerics;
using System.Reflection;
using System.Text.Json;
using Cryptopals.Set8;
BigInteger a=3,b=12,p=103,g=90;
int ell=11;
var method=typeof(SeaElkies).GetMethod("IsogenousCurves",
    BindingFlags.Static|BindingFlags.NonPublic)!;
foreach(bool integer in new[]{false,true}) {
    var relation=EtaModular.Generate(ell,integer?null:p);
    var targets=((IEnumerable<(BigInteger A,BigInteger B,BigInteger Sum)>)
        method.Invoke(null,new object[]{a,b,p,relation,g})!).ToArray();
    var expected=new[]{(new BigInteger(11),new BigInteger(20),BigInteger.Zero),
        (new BigInteger(11),new BigInteger(83),BigInteger.Zero)};
    if(!targets.SequenceEqual(expected))
        throw new ArithmeticException("The second j-partial was omitted.");
    var kernel=SeaElkies.KernelFromIsogenousCurve(ell,a,b,11,83,0,p);
    if(!kernel.SequenceEqual(new BigInteger[]{66,8,0,61,0,1}) ||
        SeaElkies.VeluTargetFromKernel(a,b,kernel,p)!=(11,83,0) ||
        !SeaElkies.KernelDividesDivisionPolynomial(a,b,p,ell,kernel) ||
        SeaElkies.CheckedKernelEigenvalue(a,b,p,ell,kernel)!=4)
        throw new ArithmeticException("Corrected kernel verification failed.");
    int order=1;
    for(BigInteger x=0;x<p;++x) {
        BigInteger value=NumberTheory.Mod(x*x*x+a*x+b,p);
        order+=value.IsZero?1:NumberTheory.PowModManual(value,(p-1)/2,p)==1?2:0;
    }
    if(order!=110) throw new ArithmeticException("Independent point count changed.");
    Console.WriteLine(JsonSerializer.Serialize(new {
        integer,order,targets=targets.Select(t=>new[]{t.A.ToString(),t.B.ToString(),t.Sum.ToString()}),
        kernel=kernel.Select(x=>x.ToString()),eigenvalue=4,trace=5
    }));
}
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.eta_modular import eta_modular_relation
    from Python.Set8.sea_elkies import (
        _isogenous_curves,
        _partial,
        checked_kernel_eigenvalue,
        kernel_divides_division_polynomial,
        kernel_from_isogenous_curve,
        velu_target_from_kernel,
    )

    protected = (
        ROOT / "outputs/research/schoof-resource-count/bin/Debug/net10.0/Harness.dll"
    )
    frozen = sha256(protected.read_bytes()).hexdigest() if protected.exists() else None
    assembly, environment = build_csharp_harness("sea-zero-difference", HARNESS)
    result = subprocess.run(
        ["dotnet", str(assembly)], cwd=ROOT, env=environment,
        check=True, capture_output=True, text=True,
    )
    csharp = [json.loads(line) for line in result.stdout.splitlines()]
    python = []
    for integer in (False, True):
        relation = eta_modular_relation(11, modulus=None if integer else 103)
        assert _partial(relation, 90, 30, 103, 0, 0) == 0
        assert _partial(relation, 90, 30, 103, 0, 1) == 0
        assert _partial(relation, 90, 30, 103, 0, 2) == 98
        targets = list(_isogenous_curves(3, 12, 103, relation, 90))
        assert targets == [(11, 20, 0), (11, 83, 0)]
        kernel = kernel_from_isogenous_curve(11, 3, 12, 11, 83, 0, 103)
        assert kernel == (66, 8, 0, 61, 0, 1)
        assert velu_target_from_kernel(3, 12, kernel, 103) == (11, 83, 0)
        assert kernel_divides_division_polynomial(3, 12, 103, 11, kernel)
        assert checked_kernel_eigenvalue(3, 12, 103, 11, kernel) == 4
        order = 1 + sum(
            1 if (value := (x**3 + 3 * x + 12) % 103) == 0
            else 2 if pow(value, 51, 103) == 1 else 0
            for x in range(103)
        )
        assert order == 110
        python.append({
            "integer": integer, "order": order,
            "targets": [[str(v) for v in target] for target in targets],
            "kernel": [str(v) for v in kernel], "eigenvalue": 4, "trace": 5,
        })
    assert csharp == python
    if frozen is not None:
        assert sha256(protected.read_bytes()).hexdigest() == frozen
    sources = (
        "scripts/check_sea_zero_difference.py", "Python/Set8/sea_elkies.py",
        "Python/Set8/eta_modular.py", "CSharp/Set8/SeaElkies.cs",
        "CSharp/Set8/EtaModular.cs", "tests/test_sea_elkies.py",
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
        "scope": "Python/C#, integer/reduced eta, nonlinear-j regression",
        "field": 103, "ell": 11, "a": 3, "b": 12, "j": 30, "g": 90,
        "partialYY": 98, "sourceSha256": {
            name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources
        }, "cases": python,
    }
    for folder in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        (folder / "sea-zero-difference-host-routes.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8",
        )
    print("PASS: zero-j-partial correction, both hosts and eta generators; order 110")


if __name__ == "__main__":
    entrypoint(main)
