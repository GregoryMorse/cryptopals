"""Compare modern/legacy Python/C# eta generators and both Newton orders.

The C# harness has its own output directory. It never rebuilds or overwrites
the challenge runner, so a concurrent long Schoof validation keeps its pinned
assembly. Legacy nullable/obsolete warnings are separate from the strict
modern build. No external package or computer-algebra system is required.
"""

from __future__ import annotations

import argparse
import json
import math
import runpy
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from time import monotonic

from _common import ROOT, entrypoint, tool_environment

LEVELS = (3, 5, 7, 11, 13, 17, 19)
MODULI = (None, 101, 1009, 233970423115425145524320034830162017933)

HARNESS = r"""using System.Numerics;
using System.Reflection;
using System.Text.Json;
using Cryptopals.Set8;
foreach (int ell in new[]{__LEVELS__})
foreach (BigInteger? p in new BigInteger?[]{null,101,1009,
    BigInteger.Parse("233970423115425145524320034830162017933")}) {
    Console.Error.WriteLine(
        $"C# eta: ell={ell}, modulus={p?.ToString() ?? "integers"}");
    var r=EtaModular.Generate(ell,p);
    var polynomial=EtaModular.Generate(
        ell,p,newtonOrder:EtaModular.NewtonOrder.Polynomial);
    if(r.Coefficients.Length!=polynomial.Coefficients.Length ||
        r.Coefficients.Where((row,index)=>
            !row.SequenceEqual(polynomial.Coefficients[index])).Any())
        throw new ArithmeticException($"C# Newton order disagreement for {ell}, {p}.");
    var method=typeof(Cryptopals.Utility).GetMethod(
        p is null ? "getModularPoly" : "getModularPolyGF",
        BindingFlags.NonPublic|BindingFlags.Static);
    object[] arguments=p is null ? new object[]{ell} : new object[]{ell,p.Value};
    var actual=r.Coefficients.Select(
        row=>row.Select(x=>x.ToString()).ToArray()).ToArray();
    List<List<Tuple<BigInteger,int>>> old;
    try { old=(List<List<Tuple<BigInteger,int>>>)method.Invoke(null,arguments); }
    catch(TargetInvocationException error) when(
        error.InnerException is IndexOutOfRangeException or ArgumentException) {
        Console.WriteLine(JsonSerializer.Serialize(new{
            ell,modulus=p?.ToString(),coefficients=actual,
            legacyError=error.InnerException.GetType().FullName}));
        continue;
    }
    var rows=new List<BigInteger[]>();
    foreach(var row in Enumerable.Reverse(old)) {
        var values=new BigInteger[row.Count==0 ? 0 : row.Max(t=>t.Item2)+1];
        foreach(var term in row) values[term.Item2]+=term.Item1;
        int n=values.Length;
        while(n>0 && values[n-1].IsZero)--n;
        rows.Add(values.Take(n).ToArray());
    }
    var expected=rows.Select(row=>row.Select(x=>x.ToString()).ToArray()).ToArray();
    if(JsonSerializer.Serialize(actual)!=JsonSerializer.Serialize(expected))
        throw new ArithmeticException($"Modern/legacy C# disagreement for {ell}, {p}.");
    Console.WriteLine(JsonSerializer.Serialize(new{ell,modulus=p?.ToString(),coefficients=actual}));
}
"""


def _canonical(rows):
    result = []
    for row in reversed(rows):
        values = [0] * (max((degree for _, degree in row), default=-1) + 1)
        for coefficient, degree in row:
            values[degree] += coefficient
        while values and values[-1] == 0:
            values.pop()
        result.append(tuple(values))
    return tuple(result)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full",
        action="store_true",
        help="check every published-field auxiliary prime",
    )
    full = parser.parse_args().full
    sys.path.insert(0, str(ROOT))
    from Python.Set5.arithmetic import integer_root
    from Python.Set8.eta_modular import eta_modular_relation
    from Python.Set8.schoof_primes import select_odd_auxiliaries

    published_field = MODULI[-1]
    levels = (
        tuple(
            select_odd_auxiliaries(
                published_field, 2 * integer_root(published_field, 2) + 2
            )
        )
        if full
        else LEVELS
    )

    names = (
        "scripts/check_sea_eta_routes.py",
        "Python/Set5/arithmetic.py",
        "Python/Set8/eta_modular.py",
        "Python/Set8/number_theory.py",
        "Python/Set8/schoof_primes.py",
        "Python/Legacy/utility.py",
        "CSharp/Set8/EtaModular.cs",
        "CSharp/Legacy/Utility.cs",
    )
    hashes = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names}
    started = monotonic()
    folder = ROOT / "outputs/research/sea-eta-parity"
    folder.mkdir(parents=True, exist_ok=True)
    legacy_source = (ROOT / "CSharp/Legacy/Utility.cs").read_text(encoding="utf-8")
    # The archived file contains the three literal characters of a mangled BOM.
    # Adapt only the harness copy, preserving every algorithm and the original.
    prefix = "\u00ef\u00bb\u00bf"
    removed_prefix = legacy_source.startswith(prefix)
    (folder / "LegacyUtility.cs").write_text(
        legacy_source.removeprefix(prefix), encoding="utf-8"
    )
    project = folder / "EtaParity.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings><Nullable>disable</Nullable>"
        "<NoWarn>SYSLIB0021;SYSLIB0045</NoWarn>"
        "</PropertyGroup><ItemGroup>"
        f'<Compile Include="{ROOT / "CSharp/Set8/EtaModular.cs"}" '
        'Link="EtaModular.cs" />'
        "</ItemGroup></Project>",
        encoding="utf-8",
    )
    (folder / "Program.cs").write_text(
        HARNESS.replace("__LEVELS__", ",".join(map(str, levels))), encoding="utf-8"
    )
    environment = tool_environment()
    # NuGet must not inspect the user's unrelated per-user configuration.
    environment["APPDATA"] = str(folder / "appdata")
    Path(environment["APPDATA"]).mkdir(exist_ok=True)
    commands = (
        [
            "dotnet",
            "restore",
            str(project),
            "--configfile",
            str(ROOT / "CSharp/NuGet.Config"),
        ],
        ["dotnet", "build", "--no-restore", str(project)],
    )
    for command in commands:
        build = subprocess.run(
            command, cwd=ROOT, env=environment, capture_output=True, text=True
        )
        if build.returncode:
            raise RuntimeError(build.stdout + build.stderr)
    result = subprocess.run(
        ["dotnet", str(folder / "bin/Debug/net10.0/EtaParity.dll")],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        check=True,
        text=True,
    )
    csharp = [json.loads(line) for line in result.stdout.splitlines()]
    if len(csharp) != len(levels) * len(MODULI):
        raise RuntimeError("Missing C# cases")
    # The historical module expects math to have been injected by its caller.
    legacy = runpy.run_path(
        str(ROOT / "Python/Legacy/utility.py"), init_globals={"math": math}
    )
    cases = []
    legacy_failures = []
    integer_relations = {}
    for item, (ell, modulus) in zip(
        csharp, ((ell, p) for ell in levels for p in MODULI), strict=True
    ):
        assert (item["ell"], item["modulus"]) == (
            ell,
            None if modulus is None else str(modulus),
        )
        print(f"Python eta: ell={ell}, modulus={modulus or 'integers'}", flush=True)
        relation = eta_modular_relation(ell, modulus=modulus)
        polynomial = eta_modular_relation(
            ell, modulus=modulus, newton_order="polynomial"
        )
        assert polynomial == relation, (ell, modulus, "Python Newton order")
        try:
            old = (
                legacy["getModularPoly"](ell)
                if modulus is None
                else legacy["getModularPolyGF"](ell, modulus)
            )
        except (IndexError, ValueError) as error:
            legacy_failures.append(
                {
                    "language": "Python",
                    "ell": ell,
                    "modulus": modulus,
                    "error": type(error).__name__,
                }
            )
        else:
            assert relation.coefficients == _canonical(old), (
                ell,
                modulus,
                "Python legacy",
            )
        if "legacyError" in item:
            legacy_failures.append(
                {
                    "language": "C#",
                    "ell": ell,
                    "modulus": modulus,
                    "error": item["legacyError"],
                }
            )
        actual = tuple(tuple(int(c) for c in row) for row in item["coefficients"])
        assert actual == relation.coefficients, (ell, modulus, "C#")
        if modulus is None:
            integer_relations[ell] = actual
        else:
            reduced = []
            for row in integer_relations[ell]:
                values = [value % modulus for value in row]
                while values and values[-1] == 0:
                    values.pop()
                reduced.append(tuple(values))
            assert tuple(reduced) == actual, (ell, modulus, "integer reduction")
        cases.append(
            {
                "ell": ell,
                "modulus": modulus,
                "xDegree": ell + 1,
                "yDegree": max(len(row) - 1 for row in actual),
                "coefficientSha256": sha256(json.dumps(actual).encode()).hexdigest(),
                "newtonOrders": ["series", "polynomial"],
            }
        )
    assert hashes == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names
    }
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "scope": (
            "Modern Python/C#, integer/field and series/polynomial Newton routes agree "
            "coefficient-for-coefficient; "
            "archived generators are compared wherever they return, "
            "with errors recorded; "
            "not a global modular-function, kernel, or full SEA proof"
        ),
        "convention": "G_ell(f(q), j(q^ell)) = 0; f=(eta(q)/eta(q^ell))^(2s)",
        "sourceSha256": hashes,
        "wallSeconds": round(monotonic() - started, 2),
        "legacyCSharpHarnessAdaptation": {"removedMangledBom": removed_prefix},
        "generatorsComparedPerCase": 6,
        "legacyAllPassed": not legacy_failures,
        "legacyFailures": legacy_failures,
        "fullPublishedPrefix": full,
        "levels": levels,
        "cases": cases,
    }
    for destination in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        destination.mkdir(parents=True, exist_ok=True)
        filename = (
            "sea-eta-full-route-parity.json" if full else "sea-eta-route-parity.json"
        )
        (destination / filename).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"PASS: {len(cases)} modern cases; {len(legacy_failures)} archived route errors"
    )


if __name__ == "__main__":
    entrypoint(main)
