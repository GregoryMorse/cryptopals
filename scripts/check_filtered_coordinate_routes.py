"""Check only the finite coordinate filter and its certified projections."""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime
from hashlib import sha256
from unittest.mock import patch

from _common import ROOT, entrypoint
from check_affine_arithmetic_routes import compile_harness, run

SOURCES = (
    "lean/IntegerCoordinateFilter.lean",
    "lean/ConcreteIntegerCoordinateFilter.lean",
    "Python/Set8/Solution8_60.py",
    "Python/Set8/elliptic_curve.py",
    "Python/Set8/number_theory.py",
    "Python/Set8/prime_field.py",
    "CSharp/Set8/Solution8_60.cs",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/PrimeField.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
    "scripts/check_filtered_coordinate_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type source = assembly.GetType("Cryptopals.Set8.Solution8_60", true)!;
MethodInfo select = source.GetMethod("ExactCoordinate", members | BindingFlags.Static)!;
Type curveType = assembly.GetType("Cryptopals.Set8.MontgomeryCurve", true)!;
MethodInfo belongs = curveType.GetMethod("IsCurveCoordinate",
    members | BindingFlags.Instance)!;
MethodInfo ladder = curveType.GetMethod("Ladder", members | BindingFlags.Instance)!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
using JsonDocument data = JsonDocument.Parse(File.ReadAllText(args[1]));
BigInteger p = Number(data.RootElement.GetProperty("prime"));
BigInteger total = Number(data.RootElement.GetProperty("total"));
object curve = Activator.CreateInstance(curveType, members | BindingFlags.Instance,
    null, [p, new BigInteger(534)], null)!;
int coordinateTests = 0, ladderCalls = 0;
foreach (JsonElement test in data.RootElement.GetProperty("cases").EnumerateArray())
{
    BigInteger order = Number(test.GetProperty("order"));
    BigInteger expected = Number(test.GetProperty("expected"));
    int start = test.GetProperty("start").GetInt32();
    if ((BigInteger)select.Invoke(null, [order, start])! != expected)
        throw new Exception("Source coordinate return differs from its certificate.");
    foreach (bool manual in new[] { false, true })
    {
        int visited = 0, calls = 0;
        BigInteger Power(BigInteger input, BigInteger scalar)
        {
            calls++;
            return (BigInteger)ladder.Invoke(curve, [input, scalar, manual])!;
        }
        BigInteger? result = null;
        for (int offset = 0; offset < test.GetProperty("tests").GetInt32(); offset++)
        {
            visited++;
            BigInteger input = (start + offset) % p;
            if (input.IsZero || (bool)belongs.Invoke(curve, [input, manual])!) continue;
            BigInteger projected = Power(input, total / order);
            if (projected.IsZero || Power(projected, order) != 0) continue;
            bool exact = true;
            foreach (JsonElement factor in test.GetProperty("factors").EnumerateArray())
                if (Power(projected, order / Number(factor)) == 0)
                { exact = false; break; }
            if (exact) { result = projected; break; }
        }
        if (result != expected || visited != test.GetProperty("tests").GetInt32() ||
            calls != test.GetProperty("ladderCalls").GetInt32())
            throw new Exception("Manual/reference filter or finite work mismatch.");
        coordinateTests += visited;
        ladderCalls += calls;
    }
}
foreach (BigInteger order in new[] { BigInteger.Zero, BigInteger.One, total + 1 })
{
    try
    {
        select.Invoke(null, [order, 2]);
        throw new Exception("Invalid order accepted.");
    }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentException) { }
}
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, coordinateTests, ladderCalls }));
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import Solution8_60 as source
    from Python.Set8.elliptic_curve import FIELD, MONTGOMERY

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    proof = (ROOT / "lean/ConcreteIntegerCoordinateFilter.lean").read_text(
        encoding="utf-8"
    )
    projections = re.findall(r"^  \| (\d+) => (\d+)$", proof, re.M)
    assert len(projections) == 7
    cases = [
        dict(
            order=order,
            expected=projected,
            start=2,
            factors=[order],
            tests=5,
            ladderCalls=3,
        )
        for order, projected in projections
    ]
    cases.append(
        dict(
            order=str(source.ATTACK_MODULUS),
            expected="215088489666258238760691880172832029182",
            start=1000,
            factors=[order for order, _ in projections],
            tests=1,
            ladderCalls=9,
        )
    )

    class CountedArithmetic:
        def __init__(self, manual: bool):
            self.manual = manual
            self.tests = self.ladders = 0

        def is_curve_coordinate(self, value: int) -> bool:
            self.tests += 1
            return MONTGOMERY.is_curve_coordinate(value, manual=self.manual)

        def ladder(self, value: int, scalar: int) -> int:
            self.ladders += 1
            return MONTGOMERY.ladder(value, scalar, manual=self.manual)

    coordinate_tests = ladder_calls = 0
    for manual in [False, True]:
        source.exact_twist_coordinate.cache_clear()
        for test in cases:
            arithmetic = CountedArithmetic(manual)
            with patch.object(source, "MONTGOMERY", arithmetic):
                if manual:
                    with patch(
                        "builtins.pow", side_effect=AssertionError("Native power used")
                    ):
                        actual = source.exact_twist_coordinate(
                            int(test["order"]), start=test["start"]
                        )
                else:
                    actual = source.exact_twist_coordinate(
                        int(test["order"]), start=test["start"]
                    )
            assert actual == int(test["expected"])
            assert arithmetic.tests == test["tests"]
            assert arithmetic.ladders == test["ladderCalls"]
            coordinate_tests += arithmetic.tests
            ladder_calls += arithmetic.ladders
    source.exact_twist_coordinate.cache_clear()
    for order in [0, 1, source.TWIST_ORDER + 1]:
        try:
            source.exact_twist_coordinate(order)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid order accepted")

    work = ROOT / "outputs/research/mathematics/filtered-coordinate-host"
    work.mkdir(parents=True, exist_ok=True)
    vectors = work / "vectors.json"
    vectors.write_text(
        json.dumps(dict(prime=str(FIELD), total=str(source.TWIST_ORDER), cases=cases)),
        encoding="utf-8",
    )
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
    expected = dict(
        passed=True, coordinateTests=coordinate_tests, ladderCalls=ladder_calls
    )
    assert json.loads(run("dotnet", harness, assembly, vectors)) == expected
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        **expected,
        configuredScans=len(cases),
        routesPerLanguage=2,
        pythonRoutes=["source-native-power", "source-manual-no-native-pow"],
        csharpRoutes=["source-native-power", "native-and-manual-filter-replay"],
        inputCases=cases,
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        buildOutput=build.strip(),
        scope=(
            "Pure finite coordinate filtering and projected arithmetic returns. "
            "Both actual source selectors equal the Lean-certified outputs. "
            "Python additionally instruments the source's manual/reference calls; "
            "C# counts a native/manual arithmetic replay. The seven prime cases "
            "take five tests each, the combined case one, with three/nine ladder "
            "calls respectively. No exchange, tag, recovery or protocol runs."
        ),
    )
    (ROOT / "docs/benchmarks/filtered-coordinate-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(expected))


if __name__ == "__main__":
    entrypoint(main)
