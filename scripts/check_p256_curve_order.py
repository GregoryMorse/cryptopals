"""Independent arithmetic checks for the exact standard P-256 order."""
# Generated C# statements retain their source layout inside the harness.
# ruff: noqa: E501

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
from dataclasses import astuple
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_curve_order import (
    certificate,
    generator_trace,
    parameters,
    render_prime,
    render_trace,
)

sys.path.insert(0, str(ROOT))
from Python.Set8.elliptic_curve import WeierstrassCurve  # noqa: E402
from Python.Set8.jacobian_batch import JacobianPoint  # noqa: E402
from Python.Set8.jacobian_scalar import binary_prefix  # noqa: E402

MODULES = (
    "P256CurveParameters",
    "IntegerJacobianScalar",
    "P256OrderPrime",
    "P256GeneratorOrder",
    "CurveCardinalityHasseBound",
    "P256CurveCardinality",
    "P256PublicConcrete",
)
SOURCES = (
    "data/research/go181/p256_amd64.go",
    "data/research/go181/p256-order-primality.json",
    "data/research/go181/p256-generator-order.json",
    "scripts/generate_p256_curve_order.py",
    "scripts/generate_p256_field_prime.py",
    "scripts/check_p256_curve_order.py",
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
) + tuple("lean/" + name + ".lean" for name in MODULES)

PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
using JsonDocument data = JsonDocument.Parse(File.ReadAllText(args[0]));
JsonElement root = data.RootElement;
static BigInteger N(JsonElement e) => BigInteger.Parse(e.GetString()!);
static EcPoint? Point(JsonElement e) => e.ValueKind == JsonValueKind.Null ? null : new(N(e[0]), N(e[1]));
static JacobianPoint J(JsonElement e) => new(N(e[0]), N(e[1]), N(e[2]));
static string[] Raw(JacobianPoint p) => [p.X.ToString(), p.Y.ToString(), p.Z.ToString()];
List<string[]> results = [];
foreach (JsonElement row in root.GetProperty("cases").EnumerateArray()) {
    BigInteger p=N(row[0]), a=N(row[1]), b=N(row[2]), scalar=N(row[4]);
    EcPoint? basis=Point(row[3]); int width=row[5].GetInt32();
    JacobianPoint start=J(row[6]), actual=JacobianScalar.BinaryPrefix(basis, scalar, width, p, a, start);
    WeierstrassCurve curve = new(p,a,b);
    EcPoint? startAffine=JacobianBatch.Affine([start],p)[0];
    EcPoint? expected=curve.Add(curve.Scale(startAffine,BigInteger.One << width),curve.Scale(basis,scalar));
    if (JacobianBatch.Affine([actual],p)[0] != expected || expected != Point(row[7]))
        throw new InvalidOperationException("Independent group prefix mismatch.");
    results.Add(Raw(actual));
}
Dictionary<BigInteger,JsonElement> nodes=root.GetProperty("prime").GetProperty("nodes")
    .EnumerateArray().ToDictionary(e=>BigInteger.Parse(e.GetProperty("number").GetString()!), e=>e);
HashSet<BigInteger> checkedPrimes=[];
void Prime(BigInteger n) {
    if (checkedPrimes.Contains(n)) return;
    if (!nodes.TryGetValue(n,out JsonElement row)) {
        if (n<2 || n>1000000) throw new InvalidOperationException("Missing Lucas node.");
        for (BigInteger d=2;d*d<=n;d++) if (n%d==0) throw new InvalidOperationException("Composite leaf.");
    } else {
        BigInteger[] factors=row.GetProperty("factors").EnumerateArray().Select(e=>BigInteger.Parse(e.GetString()!)).ToArray();
        if (factors.Aggregate(BigInteger.One,(a,b)=>a*b)!=n-1) throw new InvalidOperationException("Factorization mismatch.");
        foreach (BigInteger q in factors) {
            if (q<2 || q>=n) throw new InvalidOperationException("Nondecreasing Lucas factor.");
            Prime(q);
        }
        BigInteger a=row.GetProperty("witness").GetInt32();
        BigInteger Power(BigInteger e) {
            BigInteger manual=NumberTheory.PowModManual(a,e,n);
            if (manual!=BigInteger.ModPow(a,e,n)) throw new InvalidOperationException("Power route mismatch.");
            return manual;
        }
        if (Power(n-1)!=1 || factors.Distinct().Any(q=>Power((n-1)/q)==1))
            throw new InvalidOperationException("Invalid Lucas certificate.");
    }
    checkedPrimes.Add(n);
}
Prime(BigInteger.Parse(root.GetProperty("prime").GetProperty("order").GetString()!));
JsonElement trace=root.GetProperty("trace"), pars=trace.GetProperty("parameters");
BigInteger field=BigInteger.Parse(pars.GetProperty("P").GetString()!);
EcPoint generator=new(BigInteger.Parse(pars.GetProperty("Gx").GetString()!),
    BigInteger.Parse(pars.GetProperty("Gy").GetString()!));
JacobianPoint state=new(0,1,0);
int index=0;
foreach (JsonElement value in trace.GetProperty("bytes").EnumerateArray()) {
    state=JacobianScalar.BinaryPrefix(generator,value.GetInt32(),8,field,-3,state);
    if (!Raw(state).SequenceEqual(trace.GetProperty("points")[++index].EnumerateArray().Select(e=>e.GetString()!)))
        throw new InvalidOperationException("Generator checkpoint mismatch.");
}
if (!state.Z.IsZero) throw new InvalidOperationException("Nonzero order multiple.");
Action[] invalid = [
    () => JacobianScalar.BinaryPrefix(generator,-1,8,field,-3),
    () => JacobianScalar.BinaryPrefix(generator,256,8,field,-3),
    () => JacobianScalar.BinaryPrefix(generator,0,-1,field,-3),
    () => JacobianScalar.BinaryPrefix(generator,0,1,2,-3),
    () => JacobianScalar.BinaryPrefix(new(-1,0),0,1,field,-3),
    () => JacobianScalar.BinaryPrefix(generator,0,1,field,-3,new(0,0,field))
];
int guards=0;
foreach (Action call in invalid) {
    try { call(); } catch (ArgumentException) { guards++; }
}
if (guards!=invalid.Length) throw new InvalidOperationException("Missing arithmetic guard.");
File.WriteAllText(args[1],JsonSerializer.Serialize(new { results, lucasNodes=nodes.Count, blocks=index, guards }));
"""


def command(*args) -> None:
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True, encoding="utf8"
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])


def encode(point):
    return None if point is None else list(map(str, point))


def decode(point: JacobianPoint, prime: int):
    if not point.z:
        return None
    inverse = pow(point.z, -1, prime)
    return point.x * inverse**2 % prime, point.y * inverse**3 % prime


def main() -> None:
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    prime, trace, params = certificate(), generator_trace(), parameters()
    parameter_source = (ROOT / "lean/P256CurveParameters.lean").read_text()
    for formal, source in (
        ("order", "N"),
        ("coefficient", "B"),
        ("generatorX", "Gx"),
        ("generatorY", "Gy"),
    ):
        literal = re.search(r"def " + formal + r" : Nat := (\d+)", parameter_source)
        assert literal and int(literal.group(1)) == params[source]
    assert params["P"] == 2**256 - 2**224 + 2**192 + 2**96 - 1
    assert (
        json.loads((ROOT / "data/research/go181/p256-generator-order.json").read_text())
        == trace
    )
    assert (ROOT / "lean/P256OrderPrime.lean").read_text(
        encoding="utf8"
    ) == render_prime(prime)
    assert (ROOT / "lean/P256GeneratorOrder.lean").read_text(
        encoding="utf8"
    ) == render_trace(trace)
    cases, expected_raw = [], []

    def add_case(curve, basis, scalar, width, start_scalar, z):
        affine_start = curve.scale(basis, start_scalar)
        start = (
            JacobianPoint()
            if affine_start is None
            else JacobianPoint(
                affine_start[0] * z * z % curve.prime,
                affine_start[1] * z * z * z % curve.prime,
                z,
            )
        )
        actual = binary_prefix(basis, scalar, width, curve.prime, curve.a, start=start)
        expected = curve.add(
            curve.scale(affine_start, 1 << width), curve.scale(basis, scalar)
        )
        assert decode(actual, curve.prime) == expected
        cases.append(
            [
                str(curve.prime),
                str(curve.a),
                str(curve.b),
                encode(basis),
                str(scalar),
                width,
                list(map(str, astuple(start))),
                encode(expected),
            ]
        )
        expected_raw.append(list(map(str, astuple(actual))))

    for p in (5, 7, 11, 13):
        curve = WeierstrassCurve(p, -3, 0)
        points = [None] + [
            (x, y) for x in range(p) for y in range(p) if curve.contains((x, y))
        ]
        for basis in points[:5]:
            for width in range(6):
                for scalar in range(1 << width):
                    for start_scalar in (0, 1, 2):
                        add_case(
                            curve,
                            basis,
                            scalar,
                            width,
                            start_scalar,
                            1 + scalar % (p - 1),
                        )
    curve = WeierstrassCurve(params["P"], -3, params["B"])
    basis = (params["Gx"], params["Gy"])
    scalars = [
        0,
        1,
        2,
        15,
        16,
        17,
        255,
        256,
        257,
        params["N"] - 1,
        params["N"],
        params["N"] + 1,
        (1 << 256) - 1,
        1 << 256,
    ]
    rng = random.Random(0xA400)
    scalars += [rng.randrange(1 << 256) for _ in range(8)]
    for scalar in scalars:
        for start_scalar in (0, 1, 2):
            add_case(curve, basis, scalar, max(1, scalar.bit_length()), start_scalar, 2)
    current = JacobianPoint()
    for byte, expected in zip(trace["bytes"], trace["points"][1:], strict=True):
        current = binary_prefix(basis, byte, 8, params["P"], -3, start=current)
        assert list(map(str, astuple(current))) == expected
    assert current.z == 0
    invalid = (
        lambda: binary_prefix(basis, -1, 8, params["P"], -3),
        lambda: binary_prefix(basis, 256, 8, params["P"], -3),
        lambda: binary_prefix(basis, 0, -1, params["P"], -3),
        lambda: binary_prefix(basis, 0, 1, 2, -3),
        lambda: binary_prefix((-1, 0), 0, 1, params["P"], -3),
        lambda: binary_prefix(
            basis, 0, 1, params["P"], -3, start=JacobianPoint(0, 0, params["P"])
        ),
    )
    for call in invalid:
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("Missing arithmetic guard")
    work = ROOT / "outputs/research/mathematics/p256-curve-order-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    project = work / "CurveOrderHost.csproj"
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
    # NumberTheory references only these three pure square-root methods.
    # Copy their exact source slice to keep the arithmetic harness isolated.
    order_source = (ROOT / "CSharp/Set8/OrderCertificate.cs").read_text()
    begin = order_source.index("    internal static BigInteger IntegerSqrt(")
    end = order_source.index("    private static BigInteger RhoFactor(")
    arithmetic_source = (
        "using System.Numerics;\nnamespace Cryptopals.Set8;\n"
        "internal static class OrderCertificates\n{\n" + order_source[begin:end] + "}\n"
    )
    (work / "OrderCertificateArithmetic.cs").write_text(
        arithmetic_source, encoding="utf8"
    )
    includes += '<Compile Include="OrderCertificateArithmetic.cs" />'
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        "<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<TreatWarningsAsErrors>true</TreatWarningsAsErrors><CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>"
        "<EnableDefaultCompileItems>false</EnableDefaultCompileItems><UseSharedCompilation>false</UseSharedCompilation>"
        '<NuGetAudit>false</NuGetAudit></PropertyGroup><ItemGroup><Compile Include="Program.cs" />'
        + includes
        + "</ItemGroup></Project>",
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    matrix = dict(cases=cases, prime=prime, trace=trace)
    text = json.dumps(matrix)
    inputs, outputs = work / "input.json", work / "output.json"
    inputs.write_text(text, encoding="utf8")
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
    result = json.loads(outputs.read_text())
    assert result == dict(results=expected_raw, lucasNodes=10, blocks=32, guards=6)
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in before.items()
    )
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(text.encode()).hexdigest(),
        scalarPrefixCases=len(cases),
        generatorBlocks=32,
        lucasNodes=10,
        pinnedParameterValues=5,
        pythonGuardCases=len(invalid),
        csharpGuardCases=6,
        routes=4,
        scope="Pure finite arithmetic: recursive Lucas certificate, complete binary Jacobian prefixes and the exact standard generator period. Whole-curve cardinality is supplied by the Lean Hasse/Lagrange theorem, not by sampling.",
    )
    (ROOT / "docs/benchmarks/p256-curve-order-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(cases)} binary prefixes across four arithmetic routes; 32 generator blocks; ten Lucas nodes"
    )


if __name__ == "__main__":
    entrypoint(main)
