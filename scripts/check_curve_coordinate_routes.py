"""Check only prime-field characters, canonical roots and cubic coordinates."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from hashlib import sha256
from unittest.mock import patch

from _common import ROOT, entrypoint
from check_affine_arithmetic_routes import compile_harness, run

SOURCES = (
    "Python/Set8/elliptic_curve.py",
    "Python/Set8/prime_field.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/PrimeField.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
    "scripts/check_curve_coordinate_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type reference = assembly.GetType("Cryptopals.Set8.Curves", true)!;
Type manual = assembly.GetType("Cryptopals.Set8.PrimeField", true)!;
Type shortCurve = assembly.GetType("Cryptopals.Set8.WeierstrassCurve", true)!;
Type montgomery = assembly.GetType("Cryptopals.Set8.MontgomeryCurve", true)!;
Type pointType = assembly.GetType("Cryptopals.Set8.EcPoint", true)!;
MethodInfo character = reference.GetMethod("Legendre", members | BindingFlags.Static)!;
MethodInfo manualCharacter = manual.GetMethod("LegendreManual",
    members | BindingFlags.Static)!;
MethodInfo root = reference.GetMethod("TonelliShanks", members | BindingFlags.Static)!;
MethodInfo manualRoot = manual.GetMethod("SquareRootManual",
    members | BindingFlags.Static)!;
MethodInfo lift = shortCurve.GetMethod("PointFromX", members | BindingFlags.Instance)!;
MethodInfo manualLift = shortCurve.GetMethod("PointFromXManual",
    members | BindingFlags.Instance)!;
MethodInfo coordinate = montgomery.GetMethod("IsCurveCoordinate",
    members | BindingFlags.Instance)!;
PropertyInfo xProperty = pointType.GetProperty("X")!;
PropertyInfo yProperty = pointType.GetProperty("Y")!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
bool Same(object? actual, JsonElement expected) => actual is null
    ? expected.ValueKind == JsonValueKind.Null
    : expected.ValueKind != JsonValueKind.Null &&
      (BigInteger)actual == Number(expected);
bool Rejects(Action action)
{
    try { action(); return false; }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentException)
    { return true; }
}
using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[1]));
foreach (JsonElement test in
    document.RootElement.GetProperty("values").EnumerateArray())
{
    BigInteger prime = Number(test[0]), value = Number(test[1]);
    if (!Same(root.Invoke(null, [value, prime]), test[3]) ||
        !Same(manualRoot.Invoke(null, [value, prime, null]), test[3]))
        throw new Exception("Canonical root differs from the independent root set.");
    if (prime != 2 &&
        ((int)character.Invoke(null, [value, prime])! != test[2].GetInt32() ||
        (int)manualCharacter.Invoke(null, [value, prime])! != test[2].GetInt32()))
        throw new Exception("Character differs from the independent square set.");
}
foreach (JsonElement domain in
    document.RootElement.GetProperty("curves").EnumerateArray())
{
    BigInteger prime = Number(domain.GetProperty("prime"));
    BigInteger a = Number(domain.GetProperty("a")), b = Number(domain.GetProperty("b"));
    object shortInstance = Activator.CreateInstance(shortCurve,
        members | BindingFlags.Instance, null, [prime, a, b], null)!;
    object montgomeryInstance = Activator.CreateInstance(montgomery,
        members | BindingFlags.Instance, null, [prime, a], null)!;
    foreach (JsonElement test in domain.GetProperty("cases").EnumerateArray())
    {
        BigInteger input = Number(test[0]);
        foreach (MethodInfo method in new[] { lift, manualLift })
        {
            object? actual = method.Invoke(shortInstance, [input]);
            bool expectedNone = test[2].ValueKind == JsonValueKind.Null;
            if ((actual is null) != expectedNone || actual is not null &&
                ((BigInteger)xProperty.GetValue(actual)! != Number(test[1]) ||
                 (BigInteger)yProperty.GetValue(actual)! != Number(test[2])))
                throw new Exception("Canonical cubic lift mismatch.");
        }
        if (prime != 2)
            foreach (bool useManual in new[] { false, true })
            {
                bool actual = (bool)coordinate.Invoke(montgomeryInstance,
                    [input, useManual])!;
                if (actual != test[3].GetBoolean())
                    throw new Exception("Montgomery lift predicate mismatch.");
                if (domain.GetProperty("published").GetBoolean())
                {
                    string name = useManual
                        ? "IsCurveCoordinateManual" : "IsCurveCoordinate";
                    MethodInfo wrapper = reference.GetMethod(name,
                        members | BindingFlags.Static)!;
                    if ((bool)wrapper.Invoke(null, [input])! != actual)
                        throw new Exception("Published predicate wrapper mismatch.");
                }
            }
    }
}
foreach (int prime in new[] { -3, 0, 1, 2, 4, 6 })
    foreach (MethodInfo method in new[] { character, manualCharacter })
        if (!Rejects(() => method.Invoke(null,
            [BigInteger.Zero, new BigInteger(prime)])))
            throw new Exception("Non-odd-prime domain accepted.");
foreach (int prime in new[] { -3, 0, 1 })
    if (!Rejects(() => root.Invoke(null, [BigInteger.Zero, new BigInteger(prime)])) ||
        !Rejects(() => manualRoot.Invoke(null,
            [BigInteger.Zero, new BigInteger(prime), null])))
        throw new Exception("Invalid root modulus accepted.");
Console.WriteLine(JsonSerializer.Serialize(new { passed = true }));
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.elliptic_curve import (
        FIELD,
        MontgomeryCurve,
        WeierstrassCurve,
        legendre,
        tonelli_shanks,
    )
    from Python.Set8.prime_field import legendre_manual, square_root_manual

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 41, 97]
    values, curves = [], []
    for prime in primes:
        # This independent specification enumerates roots, with no Euler test.
        roots: dict[int, int] = {}
        for ordinate in range(prime):
            roots.setdefault(ordinate * ordinate % prime, ordinate)
        inputs = sorted(
            {value + shift * prime for value in range(prime) for shift in [-2, 0, 3]}
            | {-(1 << 260) + 11, (1 << 260) - 7}
        )
        for value in inputs:
            residue = value % prime
            character = 0 if residue == 0 else 1 if residue in roots else -1
            values.append([str(prime), str(value), character, roots.get(residue)])
        for a, b in [(-3, 0), (0, 1), (7, -11)]:
            cases = []
            for value in inputs:
                x = value % prime
                ordinate = roots.get((x * x * x + a * x + b) % prime)
                lifted = (value * value * value + a * value * value + value) % prime
                cases.append([str(value), str(x), ordinate, lifted in roots])
            curves.append(
                dict(prime=str(prime), a=str(a), b=str(b), cases=cases, published=False)
            )

    # Large-field square instances have an explicit independently supplied root.
    for ordinate in [0, 1, 2, 17, 178, FIELD // 2, FIELD - 1]:
        value = ordinate * ordinate % FIELD
        for shifted in [value - FIELD * FIELD, value, value + 3 * FIELD]:
            values.append(
                [
                    str(FIELD),
                    str(shifted),
                    int(value != 0),
                    min(ordinate, FIELD - ordinate),
                ]
            )
    # Published curve: independently known zero roots; no caller or protocol runs.
    cases = [[str(shift * FIELD), "0", None, True] for shift in [-2, 0, 3]]
    # Cubic constant zero makes the ordinate at x=0 independently known too.
    for case in cases:
        case[2] = 0
    curves.append(dict(prime=str(FIELD), a="534", b="0", cases=cases, published=True))

    for prime, value, character, expected in values:
        p, v = int(prime), int(value)
        assert tonelli_shanks(v, p) == expected
        if p != 2:
            assert legendre(v, p) == character
        with patch("builtins.pow", side_effect=AssertionError("Native power used")):
            assert square_root_manual(v, p) == expected
            if p != 2:
                assert legendre_manual(v, p) == character
    for domain in curves:
        p, a, b = int(domain["prime"]), int(domain["a"]), int(domain["b"])
        short, montgomery = WeierstrassCurve(p, a, b), MontgomeryCurve(p, a)
        for value, x, ordinate, expected in domain["cases"]:
            v = int(value)
            point = None if ordinate is None else (int(x), ordinate)
            assert short.point_from_x(v) == point
            if p != 2:
                assert montgomery.is_curve_coordinate(v) == expected
            with patch("builtins.pow", side_effect=AssertionError("Native power used")):
                assert short.point_from_x(v, manual=True) == point
                if p != 2:
                    assert montgomery.is_curve_coordinate(v, manual=True) == expected
    for function in [legendre, legendre_manual]:
        for prime in [-3, 0, 1, 2, 4, 6]:
            try:
                function(0, prime)
            except ValueError:
                pass
            else:
                raise AssertionError("Non-odd-prime domain accepted")
    for function in [tonelli_shanks, square_root_manual]:
        for prime in [-3, 0, 1]:
            try:
                function(0, prime)
            except ValueError:
                pass
            else:
                raise AssertionError("Invalid root modulus accepted")

    # Serialize all integers as strings for BigInteger, except the small symbol.
    vectors_data = dict(
        values=[
            [p, value, character, None if root is None else str(root)]
            for p, value, character, root in values
        ],
        curves=[
            dict(
                domain,
                cases=[
                    [value, x, None if root is None else str(root), present]
                    for value, x, root, present in domain["cases"]
                ],
            )
            for domain in curves
        ],
    )
    work = ROOT / "outputs/research/mathematics/curve-coordinate-host"
    work.mkdir(parents=True, exist_ok=True)
    vectors = work / "vectors.json"
    vectors.write_text(json.dumps(vectors_data), encoding="utf-8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf-8")
    build = run(
        "dotnet",
        "build",
        ROOT / "CSharp/Cryptopals.Education.csproj",
        "--no-restore",
        "-p:UseSharedCompilation=false",
        "-v:q",
    )
    harness = compile_harness(work)
    assembly = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    assert json.loads(run("dotnet", harness, assembly, vectors)) == dict(passed=True)
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        fieldValueCases=len(values),
        cubicCoordinateCases=sum(len(domain["cases"]) for domain in curves),
        exhaustiveFields=primes,
        publishedField=str(FIELD),
        pythonRoutes=["native-power", "manual-no-native-pow"],
        csharpRoutes=["native-power", "manual-square-and-multiply"],
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        buildOutput=build.strip(),
        scope=(
            "Pure characters, canonical roots and cubic-coordinate lifting. "
            "Small-field "
            "expectations independently enumerate all roots. Large-field square cases "
            "supply a known root. Includes signed/oversized inputs, zero, nonsquares, "
            "prime two for roots and explicit odd-domain guards for characters. "
            "No protocol execution or cryptographic sampling claim."
        ),
    )
    (ROOT / "docs/benchmarks/curve-coordinate-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                key: receipt[key]
                for key in ("passed", "fieldValueCases", "cubicCoordinateCases")
            }
        )
    )


if __name__ == "__main__":
    entrypoint(main)
