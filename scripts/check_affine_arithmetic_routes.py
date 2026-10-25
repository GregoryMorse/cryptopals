"""Cross-check only affine group arithmetic, canonical coordinates and signs."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256
from itertools import product
from pathlib import Path
from unittest.mock import patch

from _common import ROOT, entrypoint

SOURCES = (
    "Python/Set8/elliptic_curve.py",
    "Python/Set8/ec_bounded_log.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type curveType = assembly.GetType("Cryptopals.Set8.WeierstrassCurve", true)!;
Type pointType = assembly.GetType("Cryptopals.Set8.EcPoint", true)!;
PropertyInfo xProperty = pointType.GetProperty("X")!;
PropertyInfo yProperty = pointType.GetProperty("Y")!;
MethodInfo contains = curveType.GetMethod("Contains", members | BindingFlags.Instance)!;
MethodInfo negate = curveType.GetMethod("Negate", members | BindingFlags.Instance)!;
MethodInfo add = curveType.GetMethod("Add", members | BindingFlags.Instance)!;
MethodInfo scale = curveType.GetMethod("Scale", members | BindingFlags.Instance)!;
Type numberTheory = assembly.GetType("Cryptopals.Set8.NumberTheory", true)!;
MethodInfo inverse = numberTheory.GetMethod("Inverse", members | BindingFlags.Static)!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
object? Point(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null :
    Activator.CreateInstance(pointType, Number(value[0]), Number(value[1]));
bool Same(object? actual, JsonElement expected) => actual is null
    ? expected.ValueKind == JsonValueKind.Null
    : expected.ValueKind != JsonValueKind.Null &&
      (BigInteger)xProperty.GetValue(actual)! == Number(expected[0]) &&
      (BigInteger)yProperty.GetValue(actual)! == Number(expected[1]);
bool Rejects(Action action)
{
    try { action(); return false; }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentException)
    { return true; }
}
using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[1]));
int additionCases = 0, scalarCases = 0, inverseCases = 0, guardCases = 0;
foreach (JsonElement data in
    document.RootElement.GetProperty("curves").EnumerateArray())
{
    BigInteger prime = Number(data.GetProperty("prime"));
    object curve = Activator.CreateInstance(curveType,
        members | BindingFlags.Instance, null,
        [prime, Number(data.GetProperty("a")), Number(data.GetProperty("b"))], null)!;
    object?[] points = data.GetProperty("points").EnumerateArray()
        .Select(Point).ToArray();
    foreach (object? point in points)
        if (!(bool)contains.Invoke(curve, [point])!)
            throw new Exception("Point guard mismatch.");
    int index = 0;
    JsonElement expectedAdds = data.GetProperty("additions");
    for (int left = 0; left < points.Length; left++)
        for (int right = 0; right < points.Length; right++)
        {
            object? actual = add.Invoke(curve, [points[left], points[right], true]);
            if (!Same(actual, expectedAdds[index++]))
                throw new Exception("Affine addition mismatch.");
            additionCases++;
        }
    index = 0;
    foreach (JsonElement expected in data.GetProperty("negations").EnumerateArray())
        if (!Same(negate.Invoke(curve, [points[index++]]), expected))
            throw new Exception("Negation mismatch.");
    foreach (JsonElement test in data.GetProperty("scalars").EnumerateArray())
    {
        object? actual = scale.Invoke(curve,
            [points[test.GetProperty("point").GetInt32()],
                Number(test.GetProperty("scalar")), true]);
        if (!Same(actual, test.GetProperty("result")))
            throw new Exception("Signed scalar mismatch.");
        scalarCases++;
    }
    foreach (JsonElement invalid in data.GetProperty("invalid").EnumerateArray())
    {
        object? point = Point(invalid);
        if ((bool)contains.Invoke(curve, [point])! ||
            !Rejects(() => add.Invoke(curve, [point, null, true])))
            throw new Exception("Invalid-coordinate guard mismatch.");
        foreach (BigInteger scalar in new[]
            { -BigInteger.One, BigInteger.Zero, BigInteger.One })
            if (!Rejects(() => scale.Invoke(curve, [point, scalar, true])))
                throw new Exception("Signed invalid-coordinate guard mismatch.");
        guardCases++;
    }
    foreach (JsonElement test in data.GetProperty("inverses").EnumerateArray())
    {
        BigInteger actual = (BigInteger)inverse.Invoke(null, [Number(test[0]), prime])!;
        if (actual != Number(test[1]))
            throw new Exception("Signed Euclid inverse mismatch.");
        inverseCases++;
    }
    if (!Rejects(() => inverse.Invoke(null, [BigInteger.Zero, prime])))
        throw new Exception("Zero inverse did not reject.");
}
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, additionCases, scalarCases, inverseCases, guardCases }));
"""


def run(*arguments: str | Path) -> str:
    completed = subprocess.run(
        [str(argument) for argument in arguments],
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
    )
    if completed.returncode:
        raise RuntimeError((completed.stdout + completed.stderr)[-5000:])
    return completed.stdout


def compile_harness(work: Path) -> Path:
    """Use SDK reference assemblies directly; the helper needs no packages."""
    executable = shutil.which("dotnet")
    if executable is None:
        raise RuntimeError("The .NET SDK is required for the C# arithmetic check")
    sdk_root = Path(executable).resolve().parent
    sdk_version = run("dotnet", "--version").strip()
    compiler = sdk_root / "sdk" / sdk_version / "Roslyn/bincore/csc.dll"
    candidates = list(
        (sdk_root / "packs/Microsoft.NETCore.App.Ref").glob("*/ref/net10.0")
    )
    if not compiler.exists() or not candidates:
        raise RuntimeError("The installed SDK needs .NET 10 compiler/reference packs")
    references = max(
        candidates, key=lambda path: tuple(map(int, path.parent.parent.name.split(".")))
    )
    output = work / "bin/Debug/net10.0/AffineArithmetic.dll"
    output.parent.mkdir(parents=True, exist_ok=True)
    response = work / "compile.rsp"
    arguments = [
        "-nostdlib+",
        "-nullable:enable",
        "-target:exe",
        f'-out:"{output}"',
        *(f'-r:"{path}"' for path in sorted(references.glob("*.dll"))),
        f'"{work / "Program.cs"}"',
    ]
    response.write_text("\n".join(arguments), encoding="utf-8")
    run("dotnet", compiler, "-nologo", "-noconfig", "-warnaserror+", f"@{response}")
    output.with_suffix(".runtimeconfig.json").write_text(
        json.dumps(
            {
                "runtimeOptions": {
                    "tfm": "net10.0",
                    "framework": {"name": "Microsoft.NETCore.App", "version": "10.0.0"},
                }
            }
        ),
        encoding="utf-8",
    )
    return output


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import ec_bounded_log as manual
    from Python.Set8.elliptic_curve import (
        BASE_ORDER,
        BASE_POINT,
        WEIERSTRASS,
        WeierstrassCurve,
    )
    from Python.Set8.number_theory import inverse

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}

    def encoded(point: tuple[int, int] | None) -> list[str] | None:
        return None if point is None else [str(point[0]), str(point[1])]

    curves = []
    totals = dict(additionCases=0, scalarCases=0, inverseCases=0, guardCases=0)
    associative_triples = 0
    settings = [(5, 1, 1), (7, 0, 3), (11, -1, 1), (17, 2, 2), (19, -3, 1), (23, 1, 1)]
    domains = []
    for prime, a, b in settings:
        assert (4 * a**3 + 27 * b**2) % prime != 0
        curve = WeierstrassCurve(prime, a, b)
        points = [None] + [
            (x, y) for x in range(prime) for y in range(prime) if curve.contains((x, y))
        ]
        domains.append((curve, points, [-37, -2, -1, 0, 1, 2, 17, 37]))
    published_points = [
        WEIERSTRASS.scale(BASE_POINT, scalar) for scalar in [0, 1, -1, 2, 3, 7, 16, 31]
    ]
    domains.append(
        (
            WEIERSTRASS,
            published_points,
            [
                -BASE_ORDER - 1,
                -BASE_ORDER,
                -BASE_ORDER + 1,
                -(2**32 - 1),
                -1,
                0,
                1,
                2**32 - 1,
                BASE_ORDER - 1,
                BASE_ORDER,
                BASE_ORDER + 1,
            ],
        )
    )
    for curve, points, scalars in domains:
        prime = curve.prime
        index_of = {point: index for index, point in enumerate(points)}
        additions = [
            curve.add(left, right) for left, right in product(points, repeat=2)
        ]
        for left, right in product(range(len(points)), repeat=2):
            result = additions[left * len(points) + right]
            assert result == additions[right * len(points) + left]
            assert curve.contains(result)
        if prime < 100:
            width = len(points)
            for first, second, third in product(range(len(points)), repeat=3):
                left = index_of[additions[first * width + second]]
                right = index_of[additions[second * width + third]]
                assert (
                    additions[left * width + third] == additions[first * width + right]
                )
                associative_triples += 1
        scale_tests = [
            dict(
                point=index,
                scalar=str(scalar),
                result=encoded(curve.scale(point, scalar)),
            )
            for index, point in enumerate(points)
            for scalar in scalars
        ]
        negations = [curve.negate(point) for point in points]
        invalid = [(-1, 0), (prime, 0), (0, -1), (0, prime)]
        invalid.append(
            next(
                (x, y)
                for x in range(min(prime, 16))
                for y in range(min(prime, 16))
                if not curve.contains((x, y))
            )
        )
        for point in invalid:
            assert not curve.contains(point)
            for operation in (
                partial(curve.add, point, None),
                *(partial(curve.scale, point, scalar) for scalar in (-1, 0, 1)),
            ):
                try:
                    operation()
                except ValueError:
                    pass
                else:
                    raise AssertionError("Invalid Python coordinate accepted")
        with (
            patch.object(manual, "WEIERSTRASS", curve),
            patch("builtins.pow", side_effect=AssertionError("native pow")),
        ):
            for (left, right), expected in zip(
                product(points, repeat=2), additions, strict=True
            ):
                assert manual.add_manual(left, right) == expected
            for test in scale_tests:
                assert (
                    encoded(
                        manual.scale_manual(points[test["point"]], int(test["scalar"]))
                    )
                    == test["result"]
                )
            for point, scalar in product(invalid, (-1, 0, 1)):
                try:
                    manual.scale_manual(point, scalar)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Manual signed guard accepted invalid input")
        inverse_inputs = (
            list(range(1, prime)) if prime < 100 else [1, 2, prime - 1, BASE_ORDER]
        )
        inverse_inputs += [-1, -2, prime + 1, -prime - 2]
        inverses = [
            [str(value), str(inverse(value, prime))] for value in inverse_inputs
        ]
        assert all(
            0 <= int(answer) < prime and value * int(answer) % prime == 1
            for value, (_, answer) in zip(inverse_inputs, inverses, strict=True)
        )
        for value, answer in inverses:
            assert int(answer) == pow(int(value), -1, prime)
        totals["additionCases"] += len(additions)
        totals["scalarCases"] += len(scale_tests)
        totals["inverseCases"] += len(inverses)
        totals["guardCases"] += len(invalid)
        curves.append(
            dict(
                prime=str(prime),
                a=str(curve.a),
                b=str(curve.b),
                points=list(map(encoded, points)),
                additions=list(map(encoded, additions)),
                negations=list(map(encoded, negations)),
                scalars=scale_tests,
                invalid=list(map(encoded, invalid)),
                inverses=inverses,
            )
        )

    work = ROOT / "outputs/research/mathematics/affine-host"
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
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        curves=len(curves),
        exhaustiveSmallCurves=len(settings),
        pythonRoutes=["reference", "manual-no-native-pow"],
        csharpRoute="manual-Euclid",
        **totals,
        associativeTriples=associative_triples,
        buildOutput=build.strip(),
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        scope=(
            "Pure affine arithmetic, canonical guards, signs and group laws only; "
            "no protocol or attack execution"
        ),
    )
    (ROOT / "docs/benchmarks/affine-arithmetic-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(dict(passed=True, **totals, associativeTriples=associative_triples))
    )


if __name__ == "__main__":
    entrypoint(main)
