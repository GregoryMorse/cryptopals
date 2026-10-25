"""Check mixed Jacobian group updates and windows against affine group sums."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from hashlib import sha256
from unittest.mock import patch

from _common import ROOT, entrypoint
from check_affine_arithmetic_routes import compile_harness, run

SOURCES = (
    "Python/Set8/jacobian_batch.py",
    "Python/Set8/elliptic_curve.py",
    "Python/Set8/number_theory.py",
    "Python/Set8/Solution8_60.py",
    "CSharp/Set8/JacobianBatch.cs",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/Solution8_60.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
    "scripts/check_jacobian_group_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type batchType = assembly.GetType("Cryptopals.Set8.JacobianBatch", true)!;
Type pointType = assembly.GetType("Cryptopals.Set8.JacobianPoint", true)!;
Type affineType = assembly.GetType("Cryptopals.Set8.EcPoint", true)!;
MethodInfo doublePoint = batchType.GetMethod("Double", members | BindingFlags.Static)!;
MethodInfo addFixed = batchType.GetMethod("AddFixed", members | BindingFlags.Static)!;
MethodInfo walk = batchType.GetMethod("Walk", members | BindingFlags.Static)!;
MethodInfo affine = batchType.GetMethod("Affine", members | BindingFlags.Static)!;
PropertyInfo rawX = pointType.GetProperty("X")!;
PropertyInfo rawY = pointType.GetProperty("Y")!;
PropertyInfo rawZ = pointType.GetProperty("Z")!;
PropertyInfo affineX = affineType.GetProperty("X")!;
PropertyInfo affineY = affineType.GetProperty("Y")!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
object Point(JsonElement value) => Activator.CreateInstance(pointType,
    Number(value[0]), Number(value[1]), Number(value[2]))!;
object? Affine(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null :
    Activator.CreateInstance(affineType, Number(value[0]), Number(value[1]));
bool Same(object? actual, JsonElement expected) => actual is null
    ? expected.ValueKind == JsonValueKind.Null
    : expected.ValueKind != JsonValueKind.Null &&
      (BigInteger)affineX.GetValue(actual)! == Number(expected[0]) &&
      (BigInteger)affineY.GetValue(actual)! == Number(expected[1]);
void Check(object[] raw, JsonElement expected, BigInteger prime)
{
    Array values = Array.CreateInstance(pointType, raw.Length);
    for (int i = 0; i < raw.Length; i++)
    {
        values.SetValue(raw[i], i);
        foreach (PropertyInfo coordinate in new[] { rawX, rawY, rawZ })
        {
            BigInteger value = (BigInteger)coordinate.GetValue(raw[i])!;
            if (value < 0 || value >= prime)
                throw new Exception("Noncanonical output.");
        }
    }
    Array decoded = (Array)affine.Invoke(null, [values, prime])!;
    if (decoded.Length != expected.GetArrayLength())
        throw new Exception("Window length mismatch.");
    int index = 0;
    foreach (JsonElement item in expected.EnumerateArray())
        if (!Same(decoded.GetValue(index++), item))
            throw new Exception("Jacobian/affine group mismatch.");
}
using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[1]));
int doubles = 0, additions = 0, windows = 0, windowEntries = 0;
foreach (JsonElement domain in
    document.RootElement.GetProperty("curves").EnumerateArray())
{
    BigInteger prime = Number(domain.GetProperty("prime"));
    BigInteger a = Number(domain.GetProperty("a"));
    object[] raw = domain.GetProperty("raw").EnumerateArray().Select(Point).ToArray();
    object?[] right = domain.GetProperty("points").EnumerateArray()
        .Select(Affine).ToArray();
    Check(raw.Select(point => doublePoint.Invoke(null, [point, prime, a])!).ToArray(),
        domain.GetProperty("doubles"), prime);
    doubles += raw.Length;
    object[] added = new object[raw.Length * right.Length];
    int index = 0;
    foreach (object left in raw)
        foreach (object? point in right)
            added[index++] = addFixed.Invoke(null, [left, point, prime, a])!;
    Check(added, domain.GetProperty("additions"), prime);
    additions += added.Length;
    foreach (JsonElement test in domain.GetProperty("windows").EnumerateArray())
    {
        object start = raw[test.GetProperty("start").GetInt32()];
        object? step = right[test.GetProperty("step").GetInt32()];
        int count = test.GetProperty("count").GetInt32();
        ITuple result = (ITuple)walk.Invoke(null, [start, step, count, prime, a])!;
        object[] entries = ((Array)result[0]!).Cast<object>().ToArray();
        Check(entries, test.GetProperty("points"), prime);
        Check([result[1]!], test.GetProperty("next"), prime);
        int split = count / 2;
        ITuple first = (ITuple)walk.Invoke(null, [start, step, split, prime, a])!;
        ITuple second = (ITuple)walk.Invoke(null,
            [first[1], step, count - split, prime, a])!;
        object[] combined = ((Array)first[0]!).Cast<object>()
            .Concat(((Array)second[0]!).Cast<object>()).ToArray();
        if (!combined.SequenceEqual(entries) || !Equals(second[1], result[1]))
            throw new Exception("Window chunk/cursor mismatch.");
        windows++;
        windowEntries += count;
    }
    try
    {
        walk.Invoke(null, [raw[0], null, -1, prime, a]);
        throw new Exception("Negative window length accepted.");
    }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentOutOfRangeException) { }
}
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, doubles, additions, windows, windowEntries }));
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import jacobian_batch as jacobian
    from Python.Set8.elliptic_curve import (
        BASE_ORDER,
        BASE_POINT,
        FIELD,
        WeierstrassCurve,
    )

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    settings = [
        (3, 1, 1),
        (5, 1, 1),
        (7, 0, 3),
        (11, -1, 1),
        (17, 2, 2),
        (19, -3, 1),
        (23, 1, 1),
        (FIELD, -95051, 11279326),
        (FIELD, -380204, 90234608),
    ]
    curves = []
    totals = dict(doubles=0, additions=0, windows=0, windowEntries=0)

    def encoded(point: tuple[int, int] | None) -> list[str] | None:
        return None if point is None else list(map(str, point))

    for prime, a, b in settings:
        curve = WeierstrassCurve(prime, a, b)
        assert (4 * a**3 + 27 * b**2) % prime
        if prime < 100:
            points = [None] + [
                (x, y)
                for x in range(prime)
                for y in range(prime)
                if curve.contains((x, y))
            ]
            counts = [
                0,
                1,
                2,
                3,
                len(points) - 1,
                len(points),
                len(points) + 1,
                2 * len(points) + 3,
            ]
        elif a == -95051:
            points = [
                curve.scale(BASE_POINT, scalar)
                for scalar in [0, 1, -1, 2, 3, BASE_ORDER - 1]
            ]
            counts = [0, 1, 2, 3, 17, 33, 128]
        else:
            base = next(
                curve.point_from_x(x)
                for x in range(100)
                if curve.point_from_x(x) is not None
            )
            points = [curve.scale(base, scalar) for scalar in [0, 1, -1, 2, 3, 17]]
            counts = [0, 1, 2, 3, 17, 33, 128]
        raw_points = []
        represented = []
        for point in points:
            if point is None:
                for raw in [
                    jacobian.JacobianPoint(),
                    jacobian.JacobianPoint(0, 0, 0),
                    jacobian.JacobianPoint(prime - 1, prime - 1, 0),
                ]:
                    raw_points.append(raw)
                    represented.append(None)
            else:
                for z in sorted({1, 2 % prime, prime - 1}):
                    raw_points.append(
                        jacobian.JacobianPoint(
                            point[0] * z**2 % prime, point[1] * z**3 % prime, z
                        )
                    )
                    represented.append(point)
        expected_double = [curve.add(point, point) for point in represented]
        expected_add = [
            curve.add(left, right) for left in represented for right in points
        ]
        with patch(
            "builtins.pow", side_effect=AssertionError("Native pow is disabled")
        ):
            doubled = [jacobian.double(point, prime, a) for point in raw_points]
            added = [
                jacobian.add_fixed(left, right, prime, a)
                for left in raw_points
                for right in points
            ]
            assert jacobian.batch_affine(doubled, prime, manual=True) == expected_double
            assert jacobian.batch_affine(added, prime, manual=True) == expected_add
            assert all(
                0 <= value < prime
                for point in doubled + added
                for value in (point.x, point.y, point.z)
            )
        windows = []
        starts = sorted({0, 1, 2, 3, len(raw_points) // 2, len(raw_points) - 1})
        steps = sorted({0, 1, len(points) // 2, len(points) - 1})
        for start in starts:
            for step in steps:
                for count in counts:
                    expected = []
                    current = represented[start]
                    for _ in range(count):
                        expected.append(current)
                        current = curve.add(current, points[step])
                    with patch(
                        "builtins.pow",
                        side_effect=AssertionError("Native pow is disabled"),
                    ):
                        raw, next_cursor = jacobian.walk(
                            raw_points[start], points[step], count, prime, a
                        )
                        assert (
                            jacobian.batch_affine(raw, prime, manual=True) == expected
                        )
                        assert jacobian.batch_affine(
                            [next_cursor], prime, manual=True
                        ) == [current]
                        first, cursor = jacobian.walk(
                            raw_points[start], points[step], count // 2, prime, a
                        )
                        later, cursor = jacobian.walk(
                            cursor, points[step], count - count // 2, prime, a
                        )
                        assert first + later == raw and cursor == next_cursor
                    windows.append(
                        dict(
                            start=start,
                            step=step,
                            count=count,
                            points=list(map(encoded, expected)),
                            next=[encoded(current)],
                        )
                    )
                    totals["windows"] += 1
                    totals["windowEntries"] += count
        try:
            jacobian.walk(raw_points[0], None, -1, prime, a)
        except ValueError:
            pass
        else:
            raise AssertionError("Negative window length accepted")
        curves.append(
            dict(
                prime=str(prime),
                a=str(a),
                points=list(map(encoded, points)),
                raw=[
                    [str(point.x), str(point.y), str(point.z)] for point in raw_points
                ],
                doubles=list(map(encoded, expected_double)),
                additions=list(map(encoded, expected_add)),
                windows=windows,
            )
        )
        totals["doubles"] += len(raw_points)
        totals["additions"] += len(expected_add)
    work = ROOT / "outputs/research/mathematics/jacobian-group-host"
    work.mkdir(parents=True, exist_ok=True)
    vectors = work / "vectors.json"
    vectors.write_text(json.dumps(dict(curves=curves)), encoding="utf-8")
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
    result = json.loads(run("dotnet", harness, assembly, vectors))
    assert result == dict(passed=True, **totals)
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == expected
        for name, expected in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        **totals,
        curves=len(curves),
        exhaustiveSmallCurves=7,
        infinityEncodings=3,
        pythonRoute="manual-no-native-pow",
        csharpRoute="manual-field-and-Euclid",
        buildOutput=build.strip(),
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        scope=(
            "Pure Jacobian doubling/mixed addition/window arithmetic and group "
            "decoding, including rescalings, zero-length/chunked windows, "
            "infinity/equality/opposites and repeated subgroup wraparound; "
            "no protocol/oracle execution."
        ),
    )
    (ROOT / "docs/benchmarks/jacobian-group-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(dict(passed=True, **totals)))


if __name__ == "__main__":
    entrypoint(main)
