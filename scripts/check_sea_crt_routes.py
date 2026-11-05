"""Isolated CRT, stable-ordering and point-counter route comparisons."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
from itertools import product
import json
from math import gcd, prod
from pathlib import Path
from random import Random
import subprocess
import sys
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


CSHARP = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

var input = JsonSerializer.Deserialize<Input>(File.ReadAllText(args[0]),
    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
var steps = new List<object>();
foreach (var fixture in input.Steps)
{
    try {
        var result = SeaPointCount.Combine(BigInteger.Parse(fixture.Trace),
            BigInteger.Parse(fixture.Modulus), fixture.Residue, fixture.Ell);
        steps.Add(new { status = "ok", trace = result.Trace.ToString(), modulus = result.Modulus.ToString() });
    } catch (ArgumentException) { steps.Add(new { status = "abort" }); }
}
var groups = new List<object>();
foreach (var fixture in input.Groups)
{
    var values = fixture.Select(item => new SeaPrimeObservation(item.Ell, item.Tag, item.Candidates)).ToList();
    string[] original = values.Select(item => item.Method).ToArray();
    string[] manual = SeaObservationOrdering.Order(values, true).Select(item => item.Method).ToArray();
    string[] reference = SeaObservationOrdering.Order(values).Select(item => item.Method).ToArray();
    if (!manual.SequenceEqual(reference) || !values.Select(item => item.Method).SequenceEqual(original))
        throw new ArithmeticException("Stable ordering disagreed or mutated its input.");
    object single, combinations;
    try {
        var result = SeaPointCount.SingleAndAtkin(values);
        single = new { status = "ok", trace = result.Trace.ToString(), modulus = result.Modulus.ToString(),
            remaining = result.Atkin.Select(item => item.Method).ToArray() };
    } catch (ArgumentException) { single = new { status = "abort" }; }
    try {
        var result = SeaPointCount.Combinations(values);
        combinations = new { status = "ok", modulus = result.Modulus.ToString(),
            values = result.Values.Select(value => value.ToString()).ToArray() };
    } catch (ArgumentException) { combinations = new { status = "abort" }; }
    groups.Add(new { order = manual, single, combinations });
}
var controllers = new List<object>();
foreach (var fixture in new[] { (5, 1, 1), (7, 2, 3), (13, 2, 3), (13, -11, 16), (101, 2, 3), (1009, 2, 3) })
foreach (bool integerRelation in new[] { false, true })
foreach (bool verified in new[] { false, true })
foreach (bool manualOrdering in new[] { false, true })
{
    var (p, a, b) = fixture;
    var result = SeaPointCount.Count(a, b, p, integerRelation: integerRelation,
        verifyObservations: verified, manualOrdering: manualOrdering);
    controllers.Add(new { p, a, b, integerRelation, verified, manualOrdering,
        order = result.Order.ToString(), trace = result.Trace.ToString(),
        methods = result.Observations.Select(item => item.Method).ToArray(),
        work = result.MatchingWork, refinements = result.SchoofRefinements });
}
Console.WriteLine(JsonSerializer.Serialize(new { steps, groups, controllers }));

record Item(int Ell, string Tag, int[] Candidates);
record Step(string Trace, string Modulus, int Residue, int Ell);
record Input(Item[][] Groups, Step[] Steps);
"""


def compatible_value(residues: tuple[int, ...], moduli: list[int]) -> int:
    period = prod(moduli)
    return sum(value * (period // modulus) * pow(period // modulus, -1, modulus)
               for value, modulus in zip(residues, moduli, strict=True)) % period


def valid_moduli(moduli: list[int]) -> bool:
    previous = 1
    for modulus in moduli:
        if modulus <= 1 or gcd(previous, modulus) != 1:
            return False
        previous *= modulus
    return True


def main() -> None:
    sys.path.insert(0, str(ROOT))
    import Python.Set8.sea as sea
    from Python.Set8.sea_ordering import order_restrictions

    random = Random(0x534541)
    raw_groups = [[], [(3, [1]), (5, [-2]), (7, [6])], [(3, [0, 2]), (5, [1, 3]), (7, [2, 6])],
                  [(3, [0, 1, 2] * 10), (5, [])], [(3, []), (3, [1])],
                  [(3, [1]), (3, [2])], [(4, [-1, 1]), (9, [0, 4]), (25, [3])],
                  [(1, [0])], [(0, [0])]]
    primes = [3, 5, 7, 11, 13, 17]
    for _ in range(48):
        selected = random.sample(primes, random.randrange(0, 6))
        raw_groups.append([(ell, [random.randrange(-ell, ell) for _ in range(random.randrange(0, 5))]) for ell in selected])
    # Equal-length records have distinct identities; both relative order and
    # duplicate candidate values are observable in these fixtures.
    raw_groups.append([(ell, [0, 0]) for ell in reversed(primes)])
    groups = [[{"ell": ell, "tag": f"item-{index}", "candidates": candidates}
               for index, (ell, candidates) in enumerate(group)] for group in raw_groups]
    steps = []
    for modulus in [1, 2, 3, 6, 15, 35, (1 << 140) + 3]:
        for ell in [0, 1, 2, 3, 5, 7, 11]:
            for trace in [-2 * modulus - 1, 0, 3 * modulus + 2]:
                steps.append({"trace": str(trace), "modulus": str(modulus), "ell": ell, "residue": -ell - 2})
    folder = ROOT / "outputs/research/sea-crt-routes"
    folder.mkdir(parents=True, exist_ok=True)
    fixtures = folder / "fixtures.json"
    fixtures.write_text(json.dumps({"groups": groups, "steps": steps}), encoding="utf8")
    sources = [ROOT / p for p in ["CSharp/Shared/Entropy.cs", "CSharp/Shared/Reliability.cs", "CSharp/Set5/Arithmetic.cs",
        "CSharp/Set8/NumberTheory.cs", "CSharp/Set8/EllipticCurve.cs", "CSharp/Set8/OrderCertificate.cs",
        "CSharp/Set8/PrimeField.cs", "CSharp/Set8/SchoofPrimes.cs", "CSharp/Set8/Schoof.cs", "CSharp/Set8/EtaModular.cs"]]
    sources += sorted((ROOT / "CSharp/Set8").glob("Sea*.cs"))
    assert len(sources) == len(set(sources)) and all("Solution" not in path.name for path in sources)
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
    commands = [["dotnet", "restore", str(project_path), "--configfile", str(ROOT / "CSharp/NuGet.Config")],
                ["dotnet", "build", "--no-restore", str(project_path), "-m:1"],
                ["dotnet", str(folder / "bin/Debug/net10.0/Mathematics.dll"), str(fixtures)]]
    for index, command in enumerate(commands):
        run = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True,
                             text=True, encoding="utf8", timeout=900)
        (folder / f"stage-{index}.log").write_text(run.stdout + run.stderr, encoding="utf8")
        if run.returncode:
            raise RuntimeError((run.stdout + run.stderr)[-7000:])
    native = json.loads(run.stdout)
    for fixture, row in zip(steps, native["steps"], strict=True):
        trace, modulus, ell, residue = (int(fixture[name]) for name in ("trace", "modulus", "ell", "residue"))
        if ell <= 1 or gcd(modulus, ell) != 1:
            assert row["status"] == "abort"
            try:
                sea._combine(trace, modulus, residue, ell)
            except ValueError:
                continue
            raise AssertionError("Python accepted a noninvertible CRT step")
        expected = compatible_value((trace, residue), [modulus, ell]) if modulus > 1 else residue % ell
        actual = sea._combine(trace, modulus, residue, ell)
        assert actual == (expected, modulus * ell)
        assert row == {"status": "ok", "trace": str(expected), "modulus": str(modulus * ell)}
    for fixture, row in zip(groups, native["groups"], strict=True):
        observations = [sea.PrimeObservation(item["ell"], item["tag"], tuple(item["candidates"])) for item in fixture]
        expected_order = sorted(fixture, key=lambda item: -len(item["candidates"]))
        assert [item.method for item in order_restrictions(observations, manual=True)] == row["order"] == [item["tag"] for item in expected_order]
        assert [item.method for item in order_restrictions(observations)] == row["order"]
        assert [item.method for item in observations] == [item["tag"] for item in fixture]
        singles = [item for item in fixture if len(item["candidates"]) == 1]
        moduli = [item["ell"] for item in singles]
        if valid_moduli(moduli):
            expected = compatible_value(tuple(item["candidates"][0] for item in singles), moduli)
            actual = sea._single_and_atkin(observations)
            assert actual[:2] == (expected, prod(moduli))
            assert row["single"] == {"status": "ok", "trace": str(expected), "modulus": str(prod(moduli)),
                                      "remaining": [item["tag"] for item in fixture if len(item["candidates"]) != 1]}
        else:
            assert row["single"]["status"] == "abort"
            try:
                sea._single_and_atkin(observations)
            except ValueError:
                pass
            else:
                raise AssertionError("Python accepted a bad singleton prefix")
        moduli = [item["ell"] for item in fixture]
        if valid_moduli(moduli):
            expected = [compatible_value(choice, moduli) for choice in product(*(item["candidates"] for item in fixture))]
            assert sea._combinations(observations) == (prod(moduli), expected)
            assert row["combinations"] == {"status": "ok", "modulus": str(prod(moduli)), "values": [str(value) for value in expected]}
        else:
            assert row["combinations"]["status"] == "abort"
            try:
                sea._combinations(observations)
            except ValueError:
                pass
            else:
                raise AssertionError("Python accepted a bad combination prefix")
    original_ordering = sea.order_restrictions
    ordering_calls = {False: 0, True: 0}
    def observed_ordering(items, *, manual=False):
        ordering_calls[manual] += 1
        return original_ordering(items, manual=manual)
    sea.order_restrictions = observed_ordering
    try:
        for row in native["controllers"]:
            result = sea.count_points_sea(row["a"], row["b"], row["p"], integer_relation=row["integerRelation"],
                                          verify_observations=row["verified"], manual_ordering=row["manualOrdering"])
            direct = 1 + sum((y * y - x * x * x - row["a"] * x - row["b"]) % row["p"] == 0
                             for x in range(row["p"]) for y in range(row["p"]))
            assert result.order == int(row["order"]) == direct and result.trace == int(row["trace"])
            assert [item.method for item in result.observations] == row["methods"]
            assert result.matching_work == row["work"] and result.schoof_refinements == row["refinements"]
    finally:
        sea.order_restrictions = original_ordering
    assert all(ordering_calls.values()), ordering_calls
    # Pin the actual imported Python arithmetic closure as well as every
    # explicitly compiled C# source. No challenge solution is imported.
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename is None:
            continue
        path = Path(filename).resolve()
        if path.is_relative_to(ROOT / "Python") and path.suffix == ".py":
            relative = path.relative_to(ROOT).as_posix()
            assert "Solution" not in path.name, relative
            pins[relative] = sha256(path.read_bytes()).hexdigest()
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == h for path, h in pins.items())
    receipt = {"recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
               "scope": "Actual manual CRT, stable manual/reference ordering and both full mathematical controller routes; isolated C# sources exclude challenge solutions/global runner.",
               "sourceSha256": pins, "scriptSha256": sha256(Path(__file__).read_bytes()).hexdigest(),
               "stepCasesPerHost": len(steps), "groupCasesPerHost": len(groups),
               "controllerCasesPerHost": len(native["controllers"]), "pythonObservedOrderingCalls": ordering_calls,
               "native": native}
    (ROOT / "docs/benchmarks/sea-crt-preparation-routes.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({key: receipt[key] for key in ["passed", "stepCasesPerHost", "groupCasesPerHost", "controllerCasesPerHost", "pythonObservedOrderingCalls"]}))


if __name__ == "__main__":
    entrypoint(main)
