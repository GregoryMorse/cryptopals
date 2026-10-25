"""Check pure root signs, signed CRT, bounded group logs and scalar shortcuts."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from hashlib import sha256
from itertools import product
from unittest.mock import patch

from _common import ROOT, entrypoint
from check_affine_arithmetic_routes import compile_harness, run

SOURCES = (
    "Python/Set8/Solution8_60.py",
    "Python/Set8/elliptic_curve.py",
    "Python/Set8/prime_field.py",
    "Python/Set8/number_theory.py",
    "Python/Set8/ec_bounded_log.py",
    "Python/Set8/jacobian_batch.py",
    "CSharp/Set8/Solution8_60.cs",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/PrimeField.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/EcBoundedLog.cs",
    "CSharp/Set8/JacobianBatch.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
    "scripts/check_residue_completion_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Text.Json;
using System.Collections.Generic;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type curveType = assembly.GetType("Cryptopals.Set8.WeierstrassCurve", true)!;
Type pointType = assembly.GetType("Cryptopals.Set8.EcPoint", true)!;
Type numberTheory = assembly.GetType("Cryptopals.Set8.NumberTheory", true)!;
Type source = assembly.GetType("Cryptopals.Set8.Solution8_60", true)!;
Type logType = assembly.GetType("Cryptopals.Set8.EcBoundedLog", true)!;
MethodInfo crt = numberTheory.GetMethod("Crt", members | BindingFlags.Static)!;
MethodInfo lift = curveType.GetMethod("PointFromX", members | BindingFlags.Instance)!;
MethodInfo manualLift = curveType.GetMethod("PointFromXManual",
    members | BindingFlags.Instance)!;
MethodInfo negate = curveType.GetMethod("Negate", members | BindingFlags.Instance)!;
MethodInfo log = logType.GetMethod("Find", members | BindingFlags.Static)!;
MethodInfo batchedLog = source.GetMethod("EcBabyStepGiantStep",
    members | BindingFlags.Static)!;
MethodInfo finish = source.GetMethod("CompleteWithKangaroo",
    members | BindingFlags.Static)!;
PropertyInfo xp = pointType.GetProperty("X")!, yp = pointType.GetProperty("Y")!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
object? Point(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null :
    Activator.CreateInstance(pointType, Number(value[0]), Number(value[1]));
bool Same(object? actual, JsonElement expected) => actual is null
    ? expected.ValueKind == JsonValueKind.Null
    : expected.ValueKind != JsonValueKind.Null &&
      (BigInteger)xp.GetValue(actual)! == Number(expected[0]) &&
      (BigInteger)yp.GetValue(actual)! == Number(expected[1]);
using JsonDocument data = JsonDocument.Parse(File.ReadAllText(args[1]));
int rootCases = 0, crtCases = 0, logCases = 0, shortcutCases = 0;
foreach (JsonElement domain in data.RootElement.GetProperty("curves").EnumerateArray())
{
    object curve = Activator.CreateInstance(curveType, members | BindingFlags.Instance,
        null, [Number(domain.GetProperty("prime")), Number(domain.GetProperty("a")),
        Number(domain.GetProperty("b"))], null)!;
    foreach (JsonElement test in domain.GetProperty("cases").EnumerateArray())
    {
        foreach (MethodInfo method in new[] { lift, manualLift })
        {
            object? point = method.Invoke(curve, [Number(test[0])]);
            if (!Same(point, test[1]) ||
                !Same(negate.Invoke(curve, [point]), test[2]))
                throw new Exception("Root-sign coordinate pair mismatch.");
        }
        rootCases++;
    }
}
BigInteger[] factors = data.RootElement.GetProperty("factors")
    .EnumerateArray().Select(Number).ToArray();
foreach (JsonElement test in data.RootElement.GetProperty("crt").EnumerateArray())
{
    BigInteger[] unsigned = test.GetProperty("unsigned")
        .EnumerateArray().Select(Number).ToArray();
    BigInteger[] expected = test.GetProperty("expected")
        .EnumerateArray().Select(Number).ToArray();
    foreach (bool manual in new[] { false, true })
    {
        HashSet<BigInteger> actual = [];
        for (int mask = 0; mask < 1 << factors.Length; mask++)
        {
            BigInteger[] residues = factors.Select((factor, index) =>
                (mask >> index & 1) != 0 ? unsigned[index] : factor - unsigned[index])
                .ToArray();
            var result = ((BigInteger Value, BigInteger Period))
                crt.Invoke(null, [residues, factors, manual])!;
            actual.Add(result.Value);
        }
        if (!actual.Order().SequenceEqual(expected))
            throw new Exception("Signed manual/reference CRT mismatch.");
    }
    crtCases++;
}
foreach (JsonElement test in data.RootElement.GetProperty("logs").EnumerateArray())
{
    object basePoint = Point(test.GetProperty("base"))!;
    object? target = Point(test.GetProperty("target"));
    BigInteger upper = Number(test.GetProperty("upper"));
    BigInteger expected = Number(test.GetProperty("expected"));
    foreach (bool manual in new[] { false, true })
        if ((BigInteger)log.Invoke(null, [basePoint, target, upper, manual])!
            != expected)
            throw new Exception("Bounded first-insert search mismatch.");
    if (target is not null &&
        (BigInteger)batchedLog.Invoke(null, [basePoint, target, upper])! != expected)
        throw new Exception("Batched source bounded search mismatch.");
    logCases++;
}
foreach (JsonElement test in data.RootElement.GetProperty("shortcuts").EnumerateArray())
{
    BigInteger expected = Number(test.GetProperty("value"));
    BigInteger[] residues = [Number(test.GetProperty("residue"))];
    if ((BigInteger)finish.Invoke(null,
        [Number(test.GetProperty("public")), residues])! != expected)
        throw new Exception("Source scalar shortcut mismatch.");
    shortcutCases++;
}
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, rootCases, crtCases, logCases, shortcutCases }));
"""


def encode(point):
    return None if point is None else list(map(str, point))


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import Solution8_60 as source
    from Python.Set8 import ec_bounded_log
    from Python.Set8.elliptic_curve import (
        BASE_ORDER,
        BASE_POINT,
        FIELD,
        MONTGOMERY,
        WEIERSTRASS,
        WeierstrassCurve,
    )
    from Python.Set8.number_theory import crt

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    curves = []
    for prime in [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 41, 97]:
        for a, b in [(-3, 1), (0, 1), (1, 1)]:
            if (4 * a * a * a + 27 * b * b) % prime == 0:
                continue
            curve = WeierstrassCurve(prime, a, b)
            cases = []
            for raw in range(-prime, 2 * prime):
                x = raw % prime
                roots = [
                    y
                    for y in range(prime)
                    if y * y % prime == (x * x * x + a * x + b) % prime
                ]
                first = None if not roots else (x, min(roots))
                second = None if first is None else (x, -first[1] % prime)
                for manual in [False, True]:
                    if manual:
                        with patch(
                            "builtins.pow", side_effect=AssertionError("Native power")
                        ):
                            actual = curve.point_from_x(raw, manual=True)
                    else:
                        actual = curve.point_from_x(raw)
                    assert actual == first and curve.negate(actual) == second
                if first is not None:
                    assert {first[1], second[1]} == set(roots)
                cases.append([str(raw), encode(first), encode(second)])
            curves.append(dict(prime=str(prime), a=str(a), b=str(b), cases=cases))

    factors = source.TWIST_FACTORS
    period = source.ATTACK_MODULUS
    crts = []
    values = [
        0,
        1,
        2,
        period - 1,
        period,
        period + 1,
        BASE_ORDER - 1,
        BASE_ORDER,
        BASE_ORDER * 3 + 19,
    ]
    for value in values:
        unsigned = tuple(min(value % m, m - value % m) for m in factors)
        # Independent closed CRT formula, using native inversion as reference.
        expected = sorted(
            {
                sum(
                    (u if sign else -u) * (period // m) * pow(period // m, -1, m)
                    for u, m, sign in zip(unsigned, factors, signs, strict=True)
                )
                % period
                for signs in product([False, True], repeat=len(factors))
            }
        )
        assert list(source.signed_crt_candidates(unsigned)) == expected

        def manual_crt(residues, moduli):
            return crt(residues, moduli, manual=True)

        with (
            patch.object(source, "crt", manual_crt),
            patch("builtins.pow", side_effect=AssertionError("Native power")),
        ):
            assert list(source.signed_crt_candidates(unsigned)) == expected
        assert value % period in expected and len(expected) <= 128
        assert all(
            any(candidate % m == sign % m for sign in [u, -u])
            for candidate in expected
            for u, m in zip(unsigned, factors, strict=True)
        )
        crts.append(
            dict(unsigned=list(map(str, unsigned)), expected=list(map(str, expected)))
        )

    stride_point = WEIERSTRASS.scale(BASE_POINT, period)
    log_cases = []
    for base in [BASE_POINT, stride_point, (178, 0)]:
        for upper in [1, 4, 13, 31]:
            for quotient in sorted({0, 1, upper // 2, upper}):
                target = WEIERSTRASS.scale(base, quotient)
                expected = next(
                    q for q in range(upper + 1) if WEIERSTRASS.scale(base, q) == target
                )
                assert source._ec_baby_step_giant_step(base, target, upper) == expected
                assert ec_bounded_log.bounded_log(base, target, upper) == expected
                with patch("builtins.pow", side_effect=AssertionError("Native power")):
                    assert (
                        ec_bounded_log.bounded_log(base, target, upper, manual=True)
                        == expected
                    )
                log_cases.append(
                    dict(
                        base=encode(base),
                        target=encode(target),
                        upper=str(upper),
                        expected=str(expected),
                    )
                )

    shortcuts = []
    for quotient in [0, 1]:
        selected = 0
        for residue in range(1, 20):
            value = quotient * period + residue
            point = WEIERSTRASS.scale(BASE_POINT, value)
            if point[1] > FIELD - point[1]:
                continue
            public = MONTGOMERY.ladder(4, value)
            with (
                patch.object(
                    source, "_ec_kangaroo", side_effect=AssertionError("Not a shortcut")
                ),
                patch.object(
                    source,
                    "_ec_baby_step_giant_step",
                    side_effect=AssertionError("Not a shortcut"),
                ),
            ):
                assert source.complete_with_kangaroo(public, (residue,)) == value
            shortcuts.append(
                dict(value=str(value), residue=str(residue), public=str(public))
            )
            selected += 1
            if selected == 3:
                break
        assert selected == 3

    work = ROOT / "outputs/research/mathematics/residue-completion-host"
    work.mkdir(parents=True, exist_ok=True)
    vectors = work / "vectors.json"
    vectors.write_text(
        json.dumps(
            dict(
                curves=curves,
                factors=list(map(str, factors)),
                crt=crts,
                logs=log_cases,
                shortcuts=shortcuts,
            )
        ),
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
        passed=True,
        rootCases=sum(len(curve["cases"]) for curve in curves),
        crtCases=len(crts),
        logCases=len(log_cases),
        shortcutCases=len(shortcuts),
    )
    assert json.loads(run("dotnet", harness, assembly, vectors)) == expected
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        **expected,
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        buildOutput=build.strip(),
        scope=(
            "Pure canonical point signs, manual/reference signed CRT, bounded group "
            "logs and zero/one-quotient source shortcuts. Root fibers are exhaustively "
            "enumerated on small nonsingular odd-prime curves. Bounded log "
            "expectations "
            "use independent affine enumeration. Both actual Python/C# batched helpers "
            "and manual alternatives pass. Python executes the actual signed CRT loop; "
            "C# replays the inline mask/CRT fragment. "
            "No exchange, tag or recovery runs."
        ),
    )
    (ROOT / "docs/benchmarks/residue-completion-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(expected))


if __name__ == "__main__":
    entrypoint(main)
