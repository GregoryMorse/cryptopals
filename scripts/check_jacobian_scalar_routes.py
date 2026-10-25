"""Arithmetic-only regression checks for arbitrary-start binary prefixes."""
# Keep the isolated C# harness readable as source.
# ruff: noqa: E501

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import astuple
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_curve_order import parameters

sys.path.insert(0, str(ROOT))
from Python.Set8.elliptic_curve import WeierstrassCurve  # noqa: E402
from Python.Set8.jacobian_batch import JacobianPoint  # noqa: E402
from Python.Set8.jacobian_scalar import binary_prefix  # noqa: E402

MODULES = (
    "JacobianReductionModes",
    "JacobianPrefixGroup",
    "JacobianInfinityNormalization",
    "JacobianScalarBits",
    "JacobianScalarSource",
    "JacobianScalarAPI",
    "JacobianScalarWork",
)
SOURCES = (
    "scripts/check_jacobian_scalar_routes.py",
    "scripts/generate_p256_curve_order.py",
    "data/research/go181/p256_amd64.go",
    "Python/Set8/jacobian_scalar.py",
    "Python/Set8/jacobian_batch.py",
    "Python/Set8/elliptic_curve.py",
    "Python/Set8/number_theory.py",
    "Python/Set8/prime_field.py",
    "CSharp/Set8/JacobianScalar.cs",
    "CSharp/Set8/JacobianBatch.cs",
    "CSharp/Set8/EllipticCurve.cs",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/PrimeField.cs",
    "CSharp/Set8/OrderCertificate.cs",
) + tuple(f"lean/{module}.lean" for module in MODULES)

PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
using JsonDocument data = JsonDocument.Parse(File.ReadAllText(args[0]));
JsonElement root = data.RootElement;
static BigInteger N(JsonElement e) => BigInteger.Parse(e.GetString()!);
static EcPoint? Point(JsonElement e) => e.ValueKind == JsonValueKind.Null ? null : new(N(e[0]), N(e[1]));
static JacobianPoint J(JsonElement e) => new(N(e[0]), N(e[1]), N(e[2]));
static string[] Raw(JacobianPoint p) => [p.X.ToString(), p.Y.ToString(), p.Z.ToString()];
static EcPoint? Decode(JacobianPoint point, BigInteger prime) {
    if (point.Z.IsZero) return null;
    BigInteger z = NumberTheory.Inverse(point.Z, prime);
    return new(NumberTheory.Mod(point.X*z*z,prime), NumberTheory.Mod(point.Y*z*z*z,prime));
}
List<string[]> results = [];
foreach (JsonElement row in root.GetProperty("cases").EnumerateArray()) {
    BigInteger prime=N(row[0]), a=N(row[1]), b=N(row[2]), scalar=N(row[4]);
    EcPoint? basis=Point(row[3]); int width=row[5].GetInt32();
    JacobianPoint start=J(row[6]);
    JacobianPoint actual=JacobianScalar.BinaryPrefix(basis,scalar,width,prime,a,start);
    WeierstrassCurve curve=new(prime,a,b);
    EcPoint? expected=curve.Add(curve.Scale(Decode(start,prime),BigInteger.One<<width),curve.Scale(basis,scalar));
    if (Decode(actual,prime)!=expected || expected!=Point(row[7])) throw new Exception("Affine disagreement");
    if (width==0 && actual!=start) throw new Exception("Zero-width coordinates changed");
    results.Add(Raw(actual));
}
int guards=0;
foreach (JsonElement row in root.GetProperty("invalid").EnumerateArray()) {
    try {
        JacobianScalar.BinaryPrefix(Point(row[3]),N(row[4]),row[5].GetInt32(),N(row[0]),N(row[1]),J(row[6]));
    } catch (ArgumentException) { guards++; continue; }
    throw new Exception("Invalid arithmetic input accepted");
}
File.WriteAllText(args[1],JsonSerializer.Serialize(new {results,guards}));
"""


def command(*args) -> None:
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True, encoding="utf8"
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])


def encoded(point):
    return None if point is None else list(map(str, point))


def raw(point):
    return list(map(str, astuple(point)))


def decode(point, prime):
    if point.z == 0:
        return None
    inverse = pow(point.z, -1, prime)
    return point.x * inverse**2 % prime, point.y * inverse**3 % prime


def lifted(point, prime, scale):
    if point is None:
        return JacobianPoint()
    return JacobianPoint(
        point[0] * scale**2 % prime, point[1] * scale**3 % prime, scale
    )


def main() -> None:
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    cases, expected_raw = [], []
    outside_subgroup = zero_width = infinity_variants = 0

    def add_case(curve, base, scalar, width, start):
        nonlocal zero_width
        expected = curve.add(
            curve.scale(decode(start, curve.prime), 1 << width),
            curve.scale(base, scalar),
        )
        actual = binary_prefix(base, scalar, width, curve.prime, curve.a, start=start)
        assert decode(actual, curve.prime) == expected
        assert all(0 <= coordinate < curve.prime for coordinate in astuple(actual))
        if width == 0:
            assert actual == start
            zero_width += 1
        cases.append(
            [
                str(curve.prime),
                str(curve.a),
                str(curve.b),
                encoded(base),
                str(scalar),
                width,
                raw(start),
                encoded(expected),
            ]
        )
        expected_raw.append(raw(actual))

    group_pairs = 0
    for prime in (5, 7, 11, 13):
        curve = WeierstrassCurve(prime, -3, 0)
        points = [None] + [
            (x, y) for x in range(prime) for y in range(prime) if curve.contains((x, y))
        ]
        for base_index, base in enumerate(points):
            subgroup = {curve.scale(base, scalar) for scalar in range(len(points))}
            for start_index, start in enumerate(points):
                independent = start not in subgroup
                group_pairs += 1
                scale = 1 + (base_index + start_index) % (prime - 1)
                projective = lifted(start, prime, scale)
                for width in range(5):
                    for scalar in range(1 << width):
                        add_case(curve, base, scalar, width, projective)
                        outside_subgroup += independent
            for start in (JacobianPoint(0, 0, 0), JacobianPoint(2, 3, 0)):
                for width in range(5):
                    for scalar in range(1 << width):
                        add_case(curve, base, scalar, width, start)
                        infinity_variants += 1

    standard = parameters()
    curve = WeierstrassCurve(standard["P"], -3, standard["B"])
    generator = standard["Gx"], standard["Gy"]
    for base in (None, generator, curve.negate(generator)):
        for start in (None, generator, curve.scale(generator, 7)):
            for scalar in (
                0,
                1,
                255,
                standard["N"] - 1,
                standard["N"],
                standard["N"] + 1,
                (1 << 256) - 1,
                1 << 256,
            ):
                add_case(
                    curve,
                    base,
                    scalar,
                    max(1, scalar.bit_length()),
                    lifted(start, curve.prime, 2),
                )

    invalid = []
    infinity = JacobianPoint()

    def reject(prime=7, base=(0, 0), scalar=0, width=0, start=infinity):
        invalid.append(
            [str(prime), "-3", "0", encoded(base), str(scalar), width, raw(start)]
        )
        try:
            binary_prefix(base, scalar, width, prime, -3, start=start)
        except ValueError:
            return
        raise AssertionError("Invalid arithmetic input accepted")

    for prime in (-7, 0, 1, 2):
        reject(prime=prime)
    reject(scalar=-1)
    reject(scalar=1)
    reject(scalar=16, width=4)
    reject(width=-1)
    for coordinate in range(3):
        for value in (-1, 7):
            point = [0, 1, 0]
            point[coordinate] = value
            reject(start=JacobianPoint(*point))
    for base in ((-1, 0), (7, 0), (0, -1), (0, 7)):
        reject(base=base)

    work = ROOT / "outputs/research/mathematics/jacobian-scalar-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    includes = "".join(
        f'<Compile Include="{(ROOT / ("CSharp/Set8/" + name + ".cs")).as_posix()}" />'
        for name in (
            "NumberTheory",
            "PrimeField",
            "EllipticCurve",
            "JacobianBatch",
            "JacobianScalar",
        )
    )
    # Exact pure arithmetic slice: no challenge runners or random sources.
    order_source = (ROOT / "CSharp/Set8/OrderCertificate.cs").read_text()
    begin = order_source.index("    internal static BigInteger IntegerSqrt(")
    end = order_source.index("    private static BigInteger RhoFactor(")
    (work / "OrderCertificateArithmetic.cs").write_text(
        "using System.Numerics;\nnamespace Cryptopals.Set8;\n"
        "internal static class OrderCertificates\n{\n"
        + order_source[begin:end]
        + "}\n",
        encoding="utf8",
    )
    project = work / "JacobianScalarHost.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        "<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<TreatWarningsAsErrors>true</TreatWarningsAsErrors><CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>"
        "<EnableDefaultCompileItems>false</EnableDefaultCompileItems><UseSharedCompilation>false</UseSharedCompilation>"
        '<NuGetAudit>false</NuGetAudit></PropertyGroup><ItemGroup><Compile Include="Program.cs" />'
        '<Compile Include="OrderCertificateArithmetic.cs" />'
        + includes
        + "</ItemGroup></Project>",
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    inputs, outputs = work / "input.json", work / "output.json"
    matrix = json.dumps(dict(cases=cases, invalid=invalid))
    inputs.write_text(matrix, encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command(
        "dotnet",
        "run",
        "--project",
        project,
        "--no-restore",
        "--no-launch-profile",
        "--verbosity",
        "quiet",
        "--",
        inputs,
        outputs,
    )
    assert json.loads(outputs.read_text()) == dict(
        results=expected_raw, guards=len(invalid)
    )
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in before.items()
    )
    assert outside_subgroup > 0 and zero_width > 0 and infinity_variants > 0
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(matrix.encode()).hexdigest(),
        arithmeticRoutes=4,
        scalarPrefixCases=len(cases),
        smallCurvePointPairs=group_pairs,
        startsOutsideBaseSubgroup=outside_subgroup,
        zeroWidthCases=zero_width,
        alternateInfinityCases=infinity_variants,
        pythonGuardCases=len(invalid),
        csharpGuardCases=len(invalid),
        scope="Finite regression evidence for the general Jacobian prefix mathematics: all point pairs on four small curves, independently scaled starts, nonstandard infinity triples, zero width, standard-curve boundary scalars and input guards. Universal group, exact-coordinate and call-count claims come from the accompanying Lean theorems.",
    )
    (ROOT / "docs/benchmarks/jacobian-scalar-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(cases)} prefixes across four arithmetic routes; {outside_subgroup} starts outside the base subgroup; {len(invalid)} guards per language"
    )


if __name__ == "__main__":
    entrypoint(main)
