"""Validate both general SEA branches in both languages and coefficient rings."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from time import monotonic

from _common import ROOT, entrypoint, tool_environment

HARNESS = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
var fixture=SeaElkies.VeluTargetFromKernel(2,3,
    new BigInteger[]{-70,59,-14,1},101);
int[] fixtureRoots={2,5,7};
BigInteger fixtureS1=fixtureRoots.Sum();
BigInteger fixtureS2=fixtureRoots.Sum(x=>x*x);
BigInteger fixtureS3=fixtureRoots.Sum(x=>x*x*x);
BigInteger fixtureA=((2-5*(6*fixtureS2+2*2*fixtureRoots.Length))%101+101)%101;
BigInteger fixtureB=((3-7*(10*fixtureS3+6*2*fixtureS1+4*3*fixtureRoots.Length))%101+101)%101;
if(fixture!=(fixtureA,fixtureB,fixtureS1))
    throw new ArithmeticException("Vélu target power sums disagree with roots.");
using var input = JsonDocument.Parse(File.ReadAllText(args[0]));
foreach (var item in input.RootElement.EnumerateArray()) {
    BigInteger p=BigInteger.Parse(item.GetProperty("p").GetString()!);
    BigInteger a=BigInteger.Parse(item.GetProperty("a").GetString()!);
    BigInteger b=BigInteger.Parse(item.GetProperty("b").GetString()!);
    int ell=item.GetProperty("ell").GetInt32();
    bool integer=item.GetProperty("integer").GetBoolean();
    if(p.GetBitLength()>100)
        Console.Error.WriteLine($"C# branch: b={b}, ell={ell}, integer={integer}");
    var r=SeaElkies.TraceResidue(a,b,p,ell,integer);
    var atkin=SeaAtkin.TraceRestriction(a,b,p,ell,integer);
    if(r is not null && !SeaElkies.KernelDividesDivisionPolynomial(a,b,p,ell,r.Kernel))
        throw new ArithmeticException("Kernel is not a torsion factor.");
    if(r is not null && SeaElkies.VeluTargetFromKernel(a,b,r.Kernel,p)
        !=(r.TargetA,r.TargetB,r.CoordinateSum))
        throw new ArithmeticException("Eta target is not the candidate's Vélu quotient.");
    object? elkies=r is null ? null : new {
        ell=r.Ell,modular_root=r.ModularRoot.ToString(),
        kernel=r.Kernel.Select(x=>x.ToString()).ToArray(),
        target_a=r.TargetA.ToString(),target_b=r.TargetB.ToString(),
        coordinate_sum=r.CoordinateSum.ToString(),
        eigenvalue=r.Eigenvalue,trace=r.Trace
    };
    Console.WriteLine(JsonSerializer.Serialize(new {
        elkies, atkin=atkin is null ? null : new {
            ell=atkin.Ell,projective_order=atkin.ProjectiveOrder,
            candidates=atkin.Candidates
        }
    }));
}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full",
        action="store_true",
        help="include the complete published prime prefix",
    )
    full = parser.parse_args().full
    sys.path.insert(0, str(ROOT))
    from Python.Set5.arithmetic import integer_root
    from Python.Set8.elliptic_curve import FIELD, WeierstrassCurve
    from Python.Set8.order_certificate import certify_curve_order
    from Python.Set8.schoof_primes import select_odd_auxiliaries
    from Python.Set8.sea_atkin import atkin_restriction
    from Python.Set8.sea_elkies import (
        elkies_trace_residue,
        kernel_divides_division_polynomial,
    )
    from Python.Set8.Solution8_59 import published_order_certificates

    sources = [
        "scripts/check_sea_elkies_routes.py",
        "Python/Set8/sea_elkies.py",
        "Python/Set8/sea_atkin.py",
        "Python/Set8/prime_field.py",
        "Python/Set8/eta_modular.py",
        "Python/Set8/number_theory.py",
        "Python/Set8/schoof.py",
        "Python/Set8/division_polynomials.py",
        "Python/Set8/schoof_primes.py",
        "Python/Set8/elliptic_curve.py",
        "Python/Set8/order_certificate.py",
        "Python/Set8/Solution8_59.py",
    ]
    csharp = sorted(
        path
        for path in (ROOT / "CSharp").rglob("*.cs")
        if not {"Legacy", "obj", "bin"}.intersection(
            path.relative_to(ROOT / "CSharp").parts
        )
        and path != ROOT / "CSharp/Program.cs"
    )
    sources.extend(str(path.relative_to(ROOT)).replace("\\", "/") for path in csharp)
    hashes = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources}
    runner = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    frozen_runner = sha256(runner.read_bytes()).hexdigest() if runner.exists() else None
    started = monotonic()
    folder = ROOT / "outputs/research/sea-elkies-parity"
    folder.mkdir(parents=True, exist_ok=True)
    project = folder / "ElkiesParity.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<TreatWarningsAsErrors>true</TreatWarningsAsErrors>"
        "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>"
        '</PropertyGroup><ItemGroup><Compile Include="Program.cs" />'
        + "".join(f'<Compile Include="{path}" />' for path in csharp)
        + '<FrameworkReference Include="Microsoft.AspNetCore.App" />'
        "</ItemGroup></Project>",
        encoding="utf-8",
    )
    (folder / "Program.cs").write_text(HARNESS, encoding="utf-8")
    environment = tool_environment()
    environment["APPDATA"] = str(folder / "appdata")
    Path(environment["APPDATA"]).mkdir(exist_ok=True)
    for command in (
        [
            "dotnet",
            "restore",
            str(project),
            "--configfile",
            str(ROOT / "CSharp/NuGet.Config"),
        ],
        ["dotnet", "build", "--no-restore", str(project)],
    ):
        result = subprocess.run(
            command, cwd=ROOT, env=environment, capture_output=True, text=True
        )
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
    orders = {}
    for a in range(1, 7):
        for b in range(1, 7):
            p = 1009
            if (4 * a**3 + 27 * b**2) % p:
                orders[p, a, b] = 1 + sum(
                    1
                    if (v := (x**3 + a * x + b) % p) == 0
                    else (2 if pow(v, (p - 1) // 2, p) == 1 else 0)
                    for x in range(p)
                )
    medium = WeierstrassCurve(2_147_483_647, 2, 3)
    known_medium = 2_147_477_024
    certificate = certify_curve_order(medium, known_medium)
    assert certificate.guaranteed_point_order > certificate.hasse_interval_width_bound
    orders[medium.prime, medium.a, medium.b] = certificate.order
    for certificate in published_order_certificates():
        orders[FIELD, certificate.a, certificate.b] = certificate.order
    published_levels = (
        select_odd_auxiliaries(FIELD, 2 * integer_root(FIELD, 2) + 2)
        if full
        else (3, 5, 7, 11, 13, 17, 19, 23, 29, 31)
    )
    cases = [
        {"p": str(p), "a": str(a), "b": str(b), "ell": ell, "integer": integer}
        for p, a, b in orders
        for ell in (
            (3, 5, 7, 11, 13, 17, 19)
            if p == 1009
            else published_levels
            if p == FIELD
            else (3, 5, 7, 11, 13, 17, 19, 23, 29, 31)
        )
        for integer in (False, True)
    ]
    (folder / "cases.json").write_text(json.dumps(cases), encoding="utf-8")
    result = subprocess.run(
        [
            "dotnet",
            str(folder / "bin/Debug/net10.0/ElkiesParity.dll"),
            str(folder / "cases.json"),
        ],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    checks, hits, atkin_hits, signs = [], 0, 0, set()
    for case, actual in zip(cases, records, strict=True):
        p, a, b = (int(case[name]) for name in ("p", "a", "b"))
        ell = case["ell"]
        if p == FIELD:
            print(
                f"Python branch: b={b}, ell={ell}, integer={case['integer']}",
                flush=True,
            )
        reference = elkies_trace_residue(a, b, p, ell, integer_relation=case["integer"])
        restriction = atkin_restriction(a, b, p, ell, integer_relation=case["integer"])
        atkin = actual["atkin"]
        actual = actual["elkies"]
        if reference is None:
            assert actual is None, case
        else:
            assert actual is not None, case
            actual = {
                key: (tuple(map(int, value)) if key == "kernel" else int(value))
                for key, value in actual.items()
            }
            assert actual == asdict(reference), case
            assert reference.trace == (p + 1 - orders[p, a, b]) % ell, case
            assert kernel_divides_division_polynomial(a, b, p, ell, reference.kernel), (
                case
            )
            hits += 1
            signs.add(reference.eigenvalue > ell // 2)
        if restriction is None:
            assert atkin is None, case
        else:
            assert reference is None and atkin is not None, case
            atkin["candidates"] = tuple(atkin["candidates"])
            assert atkin == asdict(restriction), case
            actual_trace = p + 1 - orders[p, a, b]
            if actual_trace != 0:
                assert actual_trace % ell in restriction.candidates, case
            atkin_hits += 1
        checks.append(
            {
                **case,
                "elkies": None if reference is None else asdict(reference),
                "atkin": None if restriction is None else asdict(restriction),
            }
        )
    assert signs == {False, True} and hits > 0
    assert hashes == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources
    }
    assert frozen_runner == (
        sha256(runner.read_bytes()).hexdigest() if runner.exists() else None
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "scope": (
            "General Elkies kernel/trace and conditional Atkin runtime evidence; "
            "not a complete SEA or modular/isogeny formal proof"
        ),
        "sourceSha256": hashes,
        "preservedChallengeRunnerSha256": frozen_runner,
        "wallSeconds": round(monotonic() - started, 2),
        "acceptedKernels": hits,
        "atkinRestrictions": atkin_hits,
        "fullPublishedPrefix": full,
        "cases": checks,
    }
    for destination in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        destination.mkdir(parents=True, exist_ok=True)
        filename = (
            "sea-branches-full-route-parity.json"
            if full
            else "sea-elkies-route-parity.json"
        )
        (destination / filename).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"PASS: {len(checks)} paired route cases; {hits} accepted kernels, "
        f"{atkin_hits} Atkin restrictions; independent orders, both eigenvalue signs"
    )


if __name__ == "__main__":
    entrypoint(main)
