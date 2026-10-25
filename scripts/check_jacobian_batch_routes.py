"""Check only batch inversion and coordinate decoding, without protocol calls."""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from hashlib import sha256
from itertools import product
from unittest.mock import patch

from _common import ROOT, entrypoint
from check_affine_arithmetic_routes import compile_harness, run

SOURCES = (
    "Python/Set8/jacobian_batch.py",
    "Python/Set8/number_theory.py",
    "Python/Set8/Solution8_60.py",
    "CSharp/Set8/JacobianBatch.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/Solution8_60.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
    "scripts/check_jacobian_batch_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type batchType = assembly.GetType("Cryptopals.Set8.JacobianBatch", true)!;
Type pointType = assembly.GetType("Cryptopals.Set8.JacobianPoint", true)!;
Type affineType = assembly.GetType("Cryptopals.Set8.EcPoint", true)!;
MethodInfo inverses = batchType.GetMethod("Inverses", members | BindingFlags.Static)!;
MethodInfo affine = batchType.GetMethod("Affine", members | BindingFlags.Static)!;
MethodInfo x = batchType.GetMethod("X", members | BindingFlags.Static)!;
PropertyInfo xProperty = affineType.GetProperty("X")!;
PropertyInfo yProperty = affineType.GetProperty("Y")!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
BigInteger[] Numbers(JsonElement values) =>
    values.EnumerateArray().Select(Number).ToArray();
bool Rejects(Action action)
{
    try { action(); return false; }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentException) { return true; }
}
using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[1]));
int batchCases = 0, entries = 0;
foreach (JsonElement data in
    document.RootElement.GetProperty("batches").EnumerateArray())
{
    BigInteger prime = Number(data.GetProperty("prime"));
    BigInteger[] values = Numbers(data.GetProperty("values"));
    BigInteger[] expected = Numbers(data.GetProperty("inverses"));
    BigInteger[] actualInverses = (BigInteger[])inverses.Invoke(null, [values, prime])!;
    if (!actualInverses.SequenceEqual(expected))
        throw new Exception("Batch inversion mismatch.");
    Array points = Array.CreateInstance(pointType, values.Length);
    int index = 0;
    foreach (JsonElement point in data.GetProperty("points").EnumerateArray())
        points.SetValue(Activator.CreateInstance(pointType,
            Number(point[0]), Number(point[1]), Number(point[2])), index++);
    Array decoded = (Array)affine.Invoke(null, [points, prime])!;
    index = 0;
    foreach (JsonElement result in data.GetProperty("affine").EnumerateArray())
    {
        object? actual = decoded.GetValue(index++);
        if (result.ValueKind == JsonValueKind.Null)
        {
            if (actual is not null) throw new Exception("Infinity marker mismatch.");
        }
        else if (actual is null ||
            (BigInteger)xProperty.GetValue(actual)! != Number(result[0]) ||
            (BigInteger)yProperty.GetValue(actual)! != Number(result[1]))
            throw new Exception("Affine batch mismatch.");
    }
    BigInteger[] coordinates = (BigInteger[])x.Invoke(null,
        [points, prime, Number(data.GetProperty("scale")),
            Number(data.GetProperty("shift"))])!;
    if (!coordinates.SequenceEqual(Numbers(data.GetProperty("x"))))
        throw new Exception("Scaled/shifted batch mismatch.");
    if (decoded.Length != values.Length) throw new Exception("Batch length mismatch.");
    batchCases++;
    entries += values.Length;
}
foreach (BigInteger prime in new BigInteger[] { 0, 1, -1 })
    if (!Rejects(() => inverses.Invoke(null, [Array.Empty<BigInteger>(), prime])))
        throw new Exception("Invalid modulus accepted.");
foreach (BigInteger value in new BigInteger[] { -1, 5, 6 })
    if (!Rejects(() => inverses.Invoke(null, [new[] { value }, new BigInteger(5)])))
        throw new Exception("Noncanonical denominator accepted.");
Console.WriteLine(JsonSerializer.Serialize(new { passed = true, batchCases, entries }));
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import jacobian_batch as batch
    from Python.Set8.elliptic_curve import FIELD
    from Python.Set8.number_theory import inverse

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    settings: list[tuple[int, list[int]]] = []
    for prime in [2, 3, 5, 7]:
        for length in range(5):
            settings.extend(
                (prime, list(values)) for values in product(range(prime), repeat=length)
            )
    rng = random.Random(0xB47C4)
    for prime in [11, 17, 97, FIELD]:
        settings.extend(
            (prime, values)
            for values in [[], [0] * 17, [1] * 17, [0, 1, 0, prime - 1, 1, 0]]
        )
        for length in [1, 2, 3, 7, 16, 31, 128]:
            for _ in range(4):
                settings.append(
                    (
                        prime,
                        [
                            0 if rng.randrange(4) == 0 else rng.randrange(prime)
                            for _ in range(length)
                        ],
                    )
                )

    batches = []
    entries = 0
    manual_inversion_calls = 0
    for case, (prime, values) in enumerate(settings):
        points = [
            batch.JacobianPoint(
                (3 * index + value) % prime, (5 * index + 3 * value) % prime, value
            )
            for index, value in enumerate(values)
        ]
        expected = [pow(value, -1, prime) if value else 0 for value in values]
        affine = [
            None
            if not point.z
            else (point.x * reciprocal**2 % prime, point.y * reciprocal**3 % prime)
            for point, reciprocal in zip(points, expected, strict=True)
        ]
        scale, shift = (
            (-2, 0, 1, prime + 3)[case % 4],
            (-1, 0, 178, prime + 1)[case % 4],
        )
        x = [
            0 if point is None else (point[0] * scale - shift) % prime
            for point in affine
        ]
        assert batch.batch_inverses(values, prime) == expected
        assert batch.batch_affine(points, prime) == affine
        assert batch.batch_x(points, prime, scale, shift) == x
        with (
            patch("builtins.pow", side_effect=AssertionError("Native pow is disabled")),
            patch.object(batch, "inverse", wraps=inverse) as manual_inverse,
        ):
            assert batch.batch_inverses(values, prime, manual=True) == expected
            assert manual_inverse.call_count == 1
            assert batch.batch_affine(points, prime, manual=True) == affine
            assert manual_inverse.call_count == 2
            assert batch.batch_x(points, prime, scale, shift, manual=True) == x
            assert manual_inverse.call_count == 3
            manual_inversion_calls += manual_inverse.call_count
        batches.append(
            dict(
                prime=str(prime),
                values=list(map(str, values)),
                inverses=list(map(str, expected)),
                points=[[str(point.x), str(point.y), str(point.z)] for point in points],
                affine=[
                    None if point is None else list(map(str, point)) for point in affine
                ],
                scale=str(scale),
                shift=str(shift),
                x=list(map(str, x)),
            )
        )
        entries += len(values)
    for prime in [0, 1, -1]:
        try:
            batch.batch_inverses([], prime)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid modulus accepted")
    for value in [-1, 5, 6]:
        try:
            batch.batch_inverses([value], 5)
        except ValueError:
            pass
        else:
            raise AssertionError("Noncanonical denominator accepted")

    # Only these arithmetic wrappers are exercised; no protocol caller runs.
    from Python.Set8 import Solution8_60 as legacy

    point = legacy._Jacobian
    sample = [point(), point(3, 7, 1), point(4, 9, 2), point(), point(5, 11, FIELD - 1)]
    for manual in (False, True):
        assert legacy._batch_z_inverses(sample, manual=manual) == batch.batch_inverses(
            [item.z for item in sample], FIELD, manual=manual
        )
        assert legacy._batch_affine(sample, manual=manual) == batch.batch_affine(
            sample, FIELD, manual=manual
        )
        assert legacy._batch_twist_u(sample, manual=manual) == batch.batch_x(
            sample, FIELD, pow(2, -1, FIELD), 178, manual=manual
        )

    work = ROOT / "outputs/research/mathematics/jacobian-batch-host"
    work.mkdir(parents=True, exist_ok=True)
    vectors = work / "vectors.json"
    vectors.write_text(json.dumps(dict(batches=batches)), encoding="utf-8")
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
    assert result == dict(passed=True, batchCases=len(batches), entries=entries)
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == expected
        for name, expected in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        batchCases=len(batches),
        entries=entries,
        manualInversionCalls=manual_inversion_calls,
        exhaustiveFields=[2, 3, 5, 7],
        exhaustiveMaximumLength=4,
        otherFields=[11, 17, 97, str(FIELD)],
        pythonRoutes=["native-inverse", "manual-no-native-pow"],
        csharpRoute="manual-Euclid",
        buildOutput=build.strip(),
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        scope=(
            "Pure zero-aware batch inversion and affine/shifted-scaled coordinate "
            "decoding; no protocol or attack execution. Each decoder or inverse "
            "batch uses one inversion, including empty/all-zero input. Field and "
            "decoder properties are proved separately in Lean."
        ),
    )
    (ROOT / "docs/benchmarks/jacobian-batch-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            dict(
                passed=True,
                batchCases=len(batches),
                entries=entries,
                manualInversionCalls=manual_inversion_calls,
            )
        )
    )


if __name__ == "__main__":
    entrypoint(main)
