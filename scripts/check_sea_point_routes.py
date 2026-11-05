"""Isolated bounded-root, affine-group and SEA manual/reference comparisons."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


CSHARP = r"""using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cryptopals.Set8;

var input = JsonSerializer.Deserialize<Input>(File.ReadAllText(args[0]),
    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
var roots = new List<object>();
foreach (var fixture in input.Roots)
{
    try {
        var y = PrimeField.SquareRootManual(BigInteger.Parse(fixture.Value), fixture.P, fixture.Limit);
        roots.Add(new { status = y is null ? "nonsquare" : "root", root = y?.ToString() });
    } catch (SquareRootSearchExhausted) { roots.Add(new { status = "exhausted", root = (string?)null }); }
}
var groups = new List<object>();
foreach (var (p, a, b) in new[] { (5,1,1), (7,2,3), (13,2,3), (17,2,3), (29,2,3) })
{
    var curve = new WeierstrassCurve(p, a, b);
    var points = new List<EcPoint?> { null };
    for (int x = 0; x < p; ++x) for (int y = 0; y < p; ++y)
        if (curve.Contains(new EcPoint(x,y))) points.Add(new EcPoint(x,y));
    var text = new StringBuilder();
    int checks = 0;
    void Record(EcPoint? point) {
        if (!curve.Contains(point)) throw new ArithmeticException("Result left the curve.");
        text.Append(point is null ? "infinity;" : $"{point.Value.X},{point.Value.Y};"); ++checks;
    }
    foreach (var left in points) foreach (var right in points) Record(curve.Add(left, right));
    foreach (var point in points) foreach (int scalar in Enumerable.Range(-20,41)) Record(curve.Scale(point,scalar));
    int rejected = 0;
    foreach (var point in new[] { new EcPoint(-1,0), new EcPoint(p,0), new EcPoint(0,p) }) {
        try { curve.Scale(point,1); } catch (ArgumentException) { ++rejected; }
        try { curve.Add(point,null); } catch (ArgumentException) { ++rejected; }
    }
    if (rejected != 6) throw new ArithmeticException("Noncanonical coordinates were accepted.");
    groups.Add(new { p,a,b,points = points.Count,checks,rejected,
        digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString()))).ToLowerInvariant() });
}
int bucketChecks = 0;
(bool,BigInteger,BigInteger) infinity = (true,0,0), zero = (false,0,0), finite = (false,3,5),
    huge = (false,BigInteger.One << 140,1), missing = (false,5,3);
var insertionKeys = new[] { infinity,zero,finite,infinity,finite,zero,huge,infinity };
foreach (bool manual in new[] { false,true }) {
    var buckets = new SeaPointBuckets(manual);
    for (int index = 0; index < insertionKeys.Length; ++index) {
        buckets.Add(insertionKeys[index],index % 3 - 1);
        foreach (var key in new[] { infinity,zero,finite,huge,missing }) {
            var expected = Enumerable.Range(0,index+1).Where(i => insertionKeys[i] == key)
                .Select(i => new BigInteger(i % 3 - 1));
            if (!buckets.Get(key).SequenceEqual(expected)) throw new ArithmeticException("Bucket lost a copy or changed order.");
            ++bucketChecks;
        }
    }
}
var controllers = new List<object>();
foreach (var fixture in input.Curves)
foreach (bool verified in new[] { false,true })
foreach (bool manualOrdering in new[] { false,true })
foreach (bool manualTables in new[] { false,true })
foreach (int budget in new[] { 0,1,64 }) {
    var result = SeaPointCount.Count(BigInteger.Parse(fixture.A), BigInteger.Parse(fixture.B),fixture.P,
        matchingBudget: budget, verifyObservations: verified, manualOrdering: manualOrdering, manualTables: manualTables);
    controllers.Add(new { fixture.P, fixture.A, fixture.B, verified, manualOrdering, manualTables, budget,
        order = result.Order.ToString(),trace = result.Trace.ToString(),attempts = result.PointAttempts,
        work = result.MatchingWork,refinements = result.SchoofRefinements });
}
Console.WriteLine(JsonSerializer.Serialize(new { roots,groups,controllers,bucketChecks }));
record Root(int P,string Value,int Limit);
record Curve(int P,string A,string B);
record Input(Root[] Roots,Curve[] Curves);
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    import Python.Set8.elliptic_curve as arithmetic
    from Python.Set8.prime_field import SquareRootSearchExhausted, square_root_manual
    from Python.Set8.sea import count_points_sea
    from Python.Set8.sea_buckets import PointBuckets

    roots = [{"p": p, "value": str(value), "limit": limit}
             for p in [5, 7, 13, 17, 29, 41, 97]
             for value in [*range(-p, 2 * p), -(1 << 180) + 3, (1 << 192) - 11]
             for limit in [0, 1, p.bit_length()]]
    curves = [{"p": p, "a": str(a), "b": str(b)} for p, a, b in
              [(5, 1, 1), (7, 2, 3), (13, 2, 3),
               (13, 2 + 13 * (1 << 130), 3 - 13 * (1 << 140)), (101, 2, 3)]]
    folder = ROOT / "outputs/research/sea-point-routes"
    folder.mkdir(parents=True, exist_ok=True)
    fixtures = folder / "fixtures.json"
    fixtures.write_text(json.dumps({"roots": roots, "curves": curves}), encoding="utf8")
    sources = [ROOT / p for p in ["CSharp/Shared/Entropy.cs", "CSharp/Shared/Reliability.cs", "CSharp/Set5/Arithmetic.cs",
        "CSharp/Set8/NumberTheory.cs", "CSharp/Set8/EllipticCurve.cs", "CSharp/Set8/OrderCertificate.cs",
        "CSharp/Set8/PrimeField.cs", "CSharp/Set8/SchoofPrimes.cs", "CSharp/Set8/Schoof.cs", "CSharp/Set8/EtaModular.cs"]]
    sources += sorted((ROOT / "CSharp/Set8").glob("Sea*.cs"))
    assert all("Solution" not in path.name for path in sources)
    pins = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in sources}
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0", "ImplicitUsings": "enable",
                       "Nullable": "enable", "TreatWarningsAsErrors": "true", "EnableDefaultCompileItems": "false",
                       "UseSharedCompilation": "false", "BuildInParallel": "false"}.items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, "ItemGroup")
    ET.SubElement(items, "Compile", Include="Program.cs")
    for path in sources:
        ET.SubElement(items, "Compile", Include=str(path))
    project_path = folder / "Mathematics.csproj"
    ET.ElementTree(project).write(project_path, encoding="utf-8")
    (folder / "Program.cs").write_text(CSHARP, encoding="utf8")
    environment = tool_environment()
    environment.update(DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1", DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
                       DOTNET_NOLOGO="1", APPDATA=str(folder / "appdata"))
    Path(environment["APPDATA"]).mkdir(exist_ok=True)
    for index, command in enumerate([
        ["dotnet", "restore", str(project_path), "--configfile", str(ROOT / "CSharp/NuGet.Config")],
        ["dotnet", "build", "--no-restore", str(project_path), "-m:1"],
        ["dotnet", str(folder / "bin/Debug/net10.0/Mathematics.dll"), str(fixtures)],
    ]):
        result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, encoding="utf8", timeout=900)
        (folder / f"stage-{index}.log").write_text(result.stdout + result.stderr, encoding="utf8")
        if result.returncode:
            raise RuntimeError((result.stdout + result.stderr)[-7000:])
    native = json.loads(result.stdout)
    exhausted = nonsquares = 0
    for fixture, row in zip(roots, native["roots"], strict=True):
        p, value, limit = fixture["p"], int(fixture["value"]), fixture["limit"]
        direct = [y for y in range(p) if (y * y - value) % p == 0]
        try:
            actual = square_root_manual(value, p, nonresidue_budget=limit)
        except SquareRootSearchExhausted:
            assert row == {"status": "exhausted", "root": None} and direct
            assert p % 4 != 3 and value % p != 0
            assert not any(pow(z, (p - 1) // 2, p) == p - 1 for z in range(2, min(p, 2 + limit)))
            exhausted += 1
        else:
            assert row == {"status": "nonsquare" if actual is None else "root", "root": None if actual is None else str(actual)}
            assert actual == (min(direct) if direct else None)
            nonsquares += actual is None

    manual_inverse_calls = 0
    original_inverse = arithmetic.inverse
    def tracked_inverse(value, modulus):
        nonlocal manual_inverse_calls
        manual_inverse_calls += 1
        return original_inverse(value, modulus)
    arithmetic.inverse = tracked_inverse
    original_pow = getattr(arithmetic, "pow", None)
    forbid_reference_inverse = False
    def checked_pow(value, exponent, modulus=None):
        assert not (forbid_reference_inverse and exponent == -1), "Manual group route called built-in inverse"
        return pow(value, exponent) if modulus is None else pow(value, exponent, modulus)
    arithmetic.pow = checked_pow
    try:
        for row in native["groups"]:
            p, a, b = row["p"], row["a"], row["b"]
            for manual in [False, True]:
                forbid_reference_inverse = manual
                curve = arithmetic.WeierstrassCurve(p, a, b, manual=manual)
                points = [None, *((x, y) for x in range(p) for y in range(p) if curve.contains((x, y)))]
                output = [curve.add(left, right) for left in points for right in points]
                output += [curve.scale(point, scalar) for point in points for scalar in range(-20, 21)]
                assert all(curve.contains(point) for point in output)
                text = "".join("infinity;" if point is None else f"{point[0]},{point[1]};" for point in output)
                assert len(points) == row["points"] and len(output) == row["checks"] and sha256(text.encode()).hexdigest() == row["digest"]
                for point in [(-1, 0), (p, 0), (0, p)]:
                    for operation in [lambda: curve.scale(point, 1), lambda: curve.add(point, None)]:
                        try:
                            operation()
                        except ValueError:
                            continue
                        raise AssertionError("Noncanonical coordinate accepted")
        for row in native["controllers"]:
            p, a, b = row["P"], int(row["A"]), int(row["B"])
            direct = 1 + sum((y * y - x * x * x - a * x - b) % p == 0 for x in range(p) for y in range(p))
            for manual in [False, True]:
                forbid_reference_inverse = manual
                counted = count_points_sea(a, b, p, matching_budget=row["budget"], verify_observations=row["verified"],
                                           manual_ordering=row["manualOrdering"], manual_group=manual, manual_tables=row["manualTables"])
                assert counted.order == int(row["order"]) == direct and counted.trace == int(row["trace"])
                assert counted.point_attempts == row["attempts"] and counted.matching_work == row["work"]
                assert counted.schoof_refinements == row["refinements"]
                if row["verified"] or row["budget"] == 0:
                    assert counted.point_attempts == 0
    finally:
        arithmetic.inverse = original_inverse
        if original_pow is None:
            del arithmetic.pow
        else:
            arithmetic.pow = original_pow
    assert manual_inverse_calls and exhausted and nonsquares
    bucket_checks = 0
    insertion_keys = [None, (0, 0), (3, 5), None, (3, 5), (0, 0), (1 << 140, 1), None]
    for manual in [False, True]:
        buckets = PointBuckets(manual=manual)
        for index, key in enumerate(insertion_keys):
            buckets.append(key, index % 3 - 1)
            for query in [None, (0, 0), (3, 5), (1 << 140, 1), (5, 3)]:
                assert list(buckets.get(query)) == [i % 3 - 1 for i in range(index + 1) if insertion_keys[i] == query]
                bucket_checks += 1
    assert bucket_checks == native["bucketChecks"] == 80
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT / "Python") and path.suffix == ".py":
                assert "Solution" not in path.name
                pins[path.relative_to(ROOT).as_posix()] = sha256(path.read_bytes()).hexdigest()
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == expected for path, expected in pins.items())
    receipt = {"recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
               "scope": "Bounded roots and exhaustive small smooth-curve arithmetic, both Python group routes against manual C#, and actual controller routes; isolated mathematics sources only.",
               "sourceSha256": pins, "scriptSha256": sha256(Path(__file__).read_bytes()).hexdigest(),
               "rootCasesPerHost": len(roots), "exhaustedRootCases": exhausted, "nonsquareCases": nonsquares,
               "groupChecksPerRoute": sum(row["checks"] for row in native["groups"]),
               "pythonManualInverseCalls": manual_inverse_calls, "builtinInverseForbiddenOnManualRoute": True,
               "bucketLookupChecksPerHostAcrossRoutes": bucket_checks,
               "csharpControllerCases": len(native["controllers"]), "pythonControllerCases": 2 * len(native["controllers"]),
               "groups": native["groups"], "controllers": native["controllers"]}
    (ROOT / "docs/benchmarks/sea-point-routes.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({key: receipt[key] for key in ["passed", "rootCasesPerHost", "exhaustedRootCases", "groupChecksPerRoute", "pythonManualInverseCalls", "csharpControllerCases", "pythonControllerCases"]}))


if __name__ == "__main__":
    entrypoint(main)
