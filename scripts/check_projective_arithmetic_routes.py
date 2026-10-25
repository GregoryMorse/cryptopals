"""Check reduced projective arithmetic against independent affine group sums."""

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
    "Python/Set8/number_theory.py",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Cryptopals.Education.csproj",
    "scripts/check_affine_arithmetic_routes.py",
    "scripts/check_projective_arithmetic_routes.py",
)

PROGRAM = r"""using System;
using System.IO;
using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags members = BindingFlags.Public | BindingFlags.NonPublic;
Type curveType = assembly.GetType("Cryptopals.Set8.MontgomeryCurve", true)!;
MethodInfo ladder = curveType.GetMethod("Ladder", members | BindingFlags.Instance)!;
Type arithmetic = assembly.GetType("Cryptopals.Set8.NumberTheory", true)!;
MethodInfo power = arithmetic.GetMethod("PowModManual", members | BindingFlags.Static)!;
Type published = assembly.GetType("Cryptopals.Set8.Curves", true)!;
MethodInfo publishedFast = published.GetMethod("Ladder",
    members | BindingFlags.Static)!;
MethodInfo publishedManual = published.GetMethod("LadderManual",
    members | BindingFlags.Static)!;
BigInteger Number(JsonElement value) => BigInteger.Parse(value.GetString()!);
bool Rejects(Action action)
{
    try { action(); return false; }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentException)
    { return true; }
}
using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[1]));
int ladderCases = 0, scalarRejections = 0, powerCases = 0;
foreach (JsonElement domain in
    document.RootElement.GetProperty("curves").EnumerateArray())
{
    object curve = Activator.CreateInstance(curveType,
        members | BindingFlags.Instance, null,
        [Number(domain.GetProperty("prime")), Number(domain.GetProperty("a"))], null)!;
    bool isPublished = domain.GetProperty("published").GetBoolean();
    foreach (JsonElement test in domain.GetProperty("cases").EnumerateArray())
    {
        BigInteger input = Number(test[0]), scalar = Number(test[1]);
        BigInteger expected = Number(test[2]);
        foreach (bool manual in new[] { false, true })
            if ((BigInteger)ladder.Invoke(curve, [input, scalar, manual])! != expected)
                throw new Exception("Projective/affine group mismatch.");
        if (isPublished &&
            ((BigInteger)publishedFast.Invoke(null, [input, scalar])! != expected ||
            (BigInteger)publishedManual.Invoke(null, [input, scalar])! != expected))
            throw new Exception("Published arithmetic wrapper mismatch.");
        ladderCases++;
    }
    foreach (JsonElement scalar in domain.GetProperty("rejected").EnumerateArray())
    {
        foreach (bool manual in new[] { false, true })
            if (!Rejects(() => ladder.Invoke(curve,
                [BigInteger.One, Number(scalar), manual])))
                throw new Exception("Invalid scalar accepted.");
        scalarRejections++;
    }
}
foreach (JsonElement test in
    document.RootElement.GetProperty("powers").EnumerateArray())
{
    BigInteger value = Number(test[0]), exponent = Number(test[1]);
    BigInteger modulus = Number(test[2]), expected = Number(test[3]);
    BigInteger fast = BigInteger.ModPow(value, exponent, modulus);
    fast = (fast % modulus + modulus) % modulus;
    if (fast != expected ||
        (BigInteger)power.Invoke(null, [value, exponent, modulus])! != expected)
        throw new Exception("Manual modular power mismatch.");
    powerCases++;
}
foreach (BigInteger modulus in new[] { -BigInteger.One, BigInteger.Zero })
    if (!Rejects(() => power.Invoke(null, [BigInteger.One, BigInteger.One, modulus])))
        throw new Exception("Invalid power modulus accepted.");
if (!Rejects(() => power.Invoke(null,
    [BigInteger.One, -BigInteger.One, new BigInteger(5)])))
    throw new Exception("Negative exponent accepted.");
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, ladderCases, scalarRejections, powerCases }));
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.elliptic_curve import (
        BASE_ORDER,
        FIELD,
        MontgomeryCurve,
        WeierstrassCurve,
        legendre,
    )
    from Python.Set8.number_theory import pow_mod_manual

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    settings = [
        (5, 1),
        (7, -3),
        (11, 4),
        (17, -3),
        (19, 0),
        (23, 5),
        (31, -7),
        (41, 534),
        (FIELD, 534),
    ]
    curves, powers, manual_checks = [], [], []
    totals = dict(ladderCases=0, scalarRejections=0, powerCases=0)
    base_coordinates = twist_coordinates = 0

    for prime, coefficient in settings:
        assert prime > 3 and (coefficient * coefficient - 4) % prime
        shift = coefficient * pow(3, -1, prime) % prime
        short_a = (1 - 3 * shift * shift) % prime
        short_b = (2 * shift**3 - shift) % prime
        nonsquare = next(
            value for value in range(2, prime) if legendre(value, prime) == -1
        )
        base_curve = WeierstrassCurve(prime, short_a, short_b)
        twist_curve = WeierstrassCurve(
            prime, short_a * nonsquare**2 % prime, short_b * nonsquare**3 % prime
        )
        inverse_scale = pow(nonsquare, -1, prime)
        montgomery = MontgomeryCurve(prime, coefficient)
        maximum = (1 << prime.bit_length()) - 1
        is_published = prime == FIELD
        inputs = list(range(prime)) if not is_published else [0, 1, 2, 4, 6, prime - 1]
        inputs += [-prime - 1, -1, prime, prime + 1, -(1 << 4096), (1 << 4096) + 4]
        scalars = (
            list(range(maximum + 1))
            if not is_published
            else [
                0,
                1,
                2,
                3,
                37,
                (1 << 31) - 1,
                BASE_ORDER - 1,
                BASE_ORDER,
                BASE_ORDER + 1,
                1 << 127,
                maximum,
            ]
        )
        cases = []
        for raw in inputs:
            u = raw % prime
            point = base_curve.point_from_x((u + shift) % prime)
            curve, scale = base_curve, 1
            if point is None:
                curve, scale = twist_curve, inverse_scale
                point = curve.point_from_x(nonsquare * (u + shift) % prime)
                assert point is not None
                twist_coordinates += 1
            else:
                base_coordinates += 1
            for scalar in scalars:
                product = curve.scale(point, scalar)
                expected = (
                    0 if product is None else (product[0] * scale - shift) % prime
                )
                assert montgomery.ladder(raw, scalar) == expected, (
                    prime,
                    coefficient,
                    raw,
                    scalar,
                    expected,
                )
                cases.append([str(raw), str(scalar), str(expected)])
                manual_checks.append((montgomery, raw, scalar, expected))
        rejected = [
            -1,
            -2,
            1 << prime.bit_length(),
            (1 << prime.bit_length()) + 1,
            1 << 512,
        ]
        for scalar in rejected:
            for manual in (False, True):
                try:
                    montgomery.ladder(1, scalar, manual=manual)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Invalid fixed-width scalar accepted")
        for value in [
            -prime - 1,
            -prime,
            -2,
            -1,
            0,
            1,
            2,
            prime - 1,
            prime,
            prime + 1,
            1 << 4096,
        ]:
            for exponent in [0, 1, 2, 3, 17, prime - 2, (1 << 127) + 1]:
                powers.append(
                    [
                        str(value),
                        str(exponent),
                        str(prime),
                        str(pow(value, exponent, prime)),
                    ]
                )
        curves.append(
            dict(
                prime=str(prime),
                a=str(coefficient),
                published=is_published,
                cases=cases,
                rejected=list(map(str, rejected)),
            )
        )
        totals["ladderCases"] += len(cases)
        totals["scalarRejections"] += len(rejected)
    powers.extend([["-2", "0", "1", "0"], ["-2", "3", "1", "0"]])
    totals["powerCases"] = len(powers)

    with patch(
        "builtins.pow",
        side_effect=AssertionError("Native pow is disabled for the manual route"),
    ):
        for curve, raw, scalar, expected in manual_checks:
            assert curve.ladder(raw, scalar, manual=True) == expected
        for value, exponent, modulus, expected in powers:
            assert pow_mod_manual(int(value), int(exponent), int(modulus)) == int(
                expected
            )
    for arguments in [(1, -1, 5), (1, 1, 0), (1, 1, -1)]:
        try:
            pow_mod_manual(*arguments)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid modular-power domain accepted")

    work = ROOT / "outputs/research/mathematics/projective-host"
    work.mkdir(parents=True, exist_ok=True)
    vectors = work / "vectors.json"
    vectors.write_text(json.dumps(dict(curves=curves, powers=powers)), encoding="utf-8")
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
        exhaustiveSmallFields=len(settings) - 1,
        baseCoordinates=base_coordinates,
        twistCoordinates=twist_coordinates,
        pythonRoutes=["native-power", "manual-no-native-pow"],
        csharpRoutes=["native-power", "manual-power"],
        buildOutput=build.strip(),
        sourceSha256=pins,
        vectorsSha256=sha256(vectors.read_bytes()).hexdigest(),
        assemblySha256=sha256(assembly.read_bytes()).hexdigest(),
        scope=(
            "Pure projective/affine arithmetic and modular powers; no protocol or "
            "attack execution. Small fields cover every canonical input and every "
            "accepted scalar, plus signed/4096-bit inputs; published cases include "
            "order and width boundaries."
        ),
    )
    (ROOT / "docs/benchmarks/projective-arithmetic-host-routes.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(dict(passed=True, **totals)))


if __name__ == "__main__":
    entrypoint(main)
