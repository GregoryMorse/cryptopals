"""Check the reached mathematical domain and independent group arithmetic."""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_p256_point_add import affine, affine_add
from check_p256_point_add import raw_trace as add_trace
from check_p256_point_add import safe_gates as add_gates
from check_p256_point_double import raw_trace as double_trace
from check_p256_point_double import safe_gates as double_gates
from check_p256_raw_scalar import CSHARP, command, serialized
from check_p256_raw_scalar import SOURCES as RAW_SOURCES

sys.path.insert(0, str(ROOT))
from Python.Set8 import p256_raw_scalar as host  # noqa: E402
from Python.Set8 import p256_scalar_reduction as reduction  # noqa: E402

P, M = host.PRIME, host.MODULUS
ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
MODULES = (
    "Horner CoefficientStep CoefficientLoop GroupPrimitives IntegerBounds Geometry "
    "AbstractGroup TableGroup StepDomain TableLookup GroupLoop Infinity InfinityLoop "
    "GroupComplete ByteReduction PublicGroup"
).split()
SOURCES = tuple(
    sorted(
        set(
            RAW_SOURCES
            + (
                "Python/Set8/p256_scalar_reduction.py",
                "CSharp/Set8/P256ScalarReduction.cs",
                "scripts/check_p256_scalar_group.py",
            )
            + tuple("lean/P256Scalar" + module + ".lean" for module in MODULES)
        )
    )
)


def hashes() -> dict[str, str]:
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def output(trace: dict) -> tuple[int, int, int]:
    return trace["xout"], trace["yout"], trace["zout"]


def geometry(left: tuple, right: tuple, trace: dict) -> bool:
    lz, rz = left[2] % P, right[2] % P
    checked = (lz == 0 and rz == 0) or (
        lz != 0
        and rz != 0
        and (trace["h"] % P != 0 or trace["r"] % P != 0 or left[1] % P == 0)
    )
    if all(add_gates(trace).values()):
        inv = pow(M, -1, P)
        x1, y1, z1 = (v * inv % P for v in left)
        x2, y2, z2 = (v * inv % P for v in right)
        field = (z1 == z2 == 0) or (
            z1 != 0
            and z2 != 0
            and (
                (x2 * z1**2 - x1 * z2**2) % P != 0
                or (y2 * z1**3 - y1 * z2**3) % P != 0
                or y1 == 0
            )
        )
        assert checked == field
    return checked


def double_safe(point: tuple, expected: tuple) -> bool:
    trace = double_trace(*point)
    assert output(trace) == expected
    return all(double_gates(point[0], point[1], trace).values())


def add_safe(left: tuple, right: tuple, expected: tuple) -> bool:
    trace = add_trace(left, right)
    assert output(trace) == expected
    return all(add_gates(trace).values()) and geometry(left, right, trace)


def table_check(rows: tuple) -> bool:
    doubles = ((1, 2), (2, 4), (4, 8), (8, 16), (3, 6), (5, 10), (6, 12), (7, 14))
    additions = ((2, 3), (4, 5), (8, 9), (6, 7), (10, 11), (12, 13), (14, 15))
    checked = [double_safe(rows[a - 1], rows[b - 1]) for a, b in doubles]
    checked += [add_safe(rows[a - 1], rows[0], rows[b - 1]) for a, b in additions]
    return all(checked)


def sign_check(point: tuple, sign: int) -> bool:
    return sign == 0 or point[1] <= P or point[2] % P == 0


def step_check(before: tuple, step: host.Step) -> bool:
    d1, d2, d3, d4, d5, selected, signed, added, _, _ = step.values
    if step.zero_before == 0:
        return sign_check(selected, step.sign)
    doubles = all(
        double_safe(a, b)
        for a, b in zip((before, d1, d2, d3, d4), (d1, d2, d3, d4, d5), strict=True)
    )
    if step.magnitude == 0:
        return doubles
    return doubles and sign_check(selected, step.sign) and add_safe(d5, signed, added)


def decode(point: tuple):
    inv = pow(M, -1, P)
    return affine(tuple(v * inv % P for v in point))


def multiply(point, scalar: int):
    if scalar < 0:
        return multiply(None if point is None else (point[0], -point[1] % P), -scalar)
    result = None
    while scalar:
        if scalar & 1:
            result = affine_add(result, point)
        point = affine_add(point, point)
        scalar >>= 1
    return result


def main() -> None:
    before = hashes()
    rng = random.Random(0xA3C2B)
    generator = (
        int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16),
        int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16),
    )
    scalars = [
        0,
        1,
        2,
        15,
        16,
        17,
        31,
        32,
        33,
        1 << 32,
        1 << 64,
        1 << 254,
        (1 << 255) - 1,
        ORDER - 1,
        ORDER,
        ORDER + 1,
        M - 1,
    ]
    points = []
    for z in (1, 2, P - 1):
        points.append(
            (generator[0] * z**2 * M % P, generator[1] * z**3 * M % P, z * M % P)
        )
    points += [
        (0, M - 1, 0),
        (M - 1, M - 1, P),
        (0, 0, M % P),
        (0, M - 1, M % P),
    ]
    points += [tuple(rng.randrange(M) for _ in range(3)) for _ in range(4)]
    cases = [(*point, scalar) for point in points for scalar in scalars]
    orders = [1, 2, 3, 17, ORDER, M]
    reductions = [(bytes([b]), order) for order in orders for b in range(256)]
    reductions += [
        (value.to_bytes(33, "big"), order)
        for order in orders
        for value in (0, 1, order - 1, order, order + 1, M - 1, M, M + 1)
    ]
    reductions += [
        (bytes(rng.randrange(256) for _ in range(length)), ORDER)
        for length in (0, 2, 16, 31, 32, 33, 64, 128, 1024)
    ]
    matrix = dict(
        controls=[],
        cases=[[str(v) for v in row] for row in cases],
        reductions=[[data.hex(), str(order)] for data, order in reductions],
    )
    work = ROOT / "outputs/research/mathematics/scalar-group-host"
    work.mkdir(parents=True, exist_ok=True)
    extra = r"""List<string> reductions = [];
foreach (JsonElement row in root.GetProperty("reductions").EnumerateArray()) {
    byte[] data = Convert.FromHexString(row[0].GetString()!);
    BigInteger order = BigInteger.Parse(row[1].GetString()!);
    BigInteger manual = P256ScalarReduction.ReduceBytes(data, order);
    if (manual != P256ScalarReduction.ReduceBytes(data, order, false))
        throw new InvalidOperationException("Byte reduction mismatch.");
    reductions.Add(manual.ToString());
}
int invalidOrders = 0;
foreach (BigInteger order in new BigInteger[] { -1, 0, (BigInteger.One << 256) + 1 }) {
    try { P256ScalarReduction.ReduceBytes([], order); }
    catch (ArgumentOutOfRangeException) { invalidOrders++; }
}
if (invalidOrders != 3) throw new InvalidOperationException("Missing order guard.");
"""
    program = CSHARP.replace(
        "List<object> runs = [];", extra + "\nList<object> runs = [];"
    )
    program = program.replace(
        "new { controls = controlResults, runs }",
        "new { controls = controlResults, runs, reductions }",
    )
    (work / "Program.cs").write_text(program, encoding="utf8")
    project = work / "ScalarGroupHost.csproj"
    includes = "".join(
        f'<Compile Include="{(ROOT / ("CSharp/Set8/" + name + ".cs")).as_posix()}" />'
        for name in (
            "P256WindowTable",
            "P256WindowSelect",
            "P256RawScalar",
            "P256ScalarReduction",
        )
    )
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        "<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings>"
        "<Nullable>enable</Nullable><TreatWarningsAsErrors>true</TreatWarningsAsErrors>"
        "<CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>"
        "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>"
        "<UseSharedCompilation>false</UseSharedCompilation><NuGetAudit>false</NuGetAudit>"
        '</PropertyGroup><ItemGroup><Compile Include="Program.cs" />'
        + includes
        + "</ItemGroup></Project>",
        encoding="utf8",
    )
    (work / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    inputs, results = work / "input.json", work / "result.json"
    text = json.dumps(matrix)
    inputs.write_text(text, encoding="utf8")
    command(
        "dotnet",
        "restore",
        project,
        "--configfile",
        work / "NuGet.Config",
        "--verbosity",
        "quiet",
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
        results,
    )
    csharp = json.loads(results.read_text())
    for number, (data, order) in enumerate(reductions):
        actual = reduction.reduce_bytes(data, order)
        assert (
            actual
            == reduction.reduce_bytes(data, order, manual=False)
            == int.from_bytes(data, "big") % order
        )
        assert str(actual) == csharp["reductions"][number]
    for order in (-1, 0, M + 1):
        try:
            reduction.reduce_bytes(b"", order)
        except ValueError:
            pass
        else:
            raise AssertionError("Missing order guard")
    accepted = rejected = zero_cases = infinity_cases = published = 0
    for number, row in enumerate(cases):
        point, scalar = tuple(row[:3]), row[3]
        run = host.calculate(point, scalar)
        assert run == host.calculate(point, scalar, manual=False)
        assert serialized(run) == csharp["runs"][number]
        rows = tuple(
            host.points.read_point(list(run.table), slot) for slot in range(16)
        )
        current, flags = run.initial, []
        for step in run.steps:
            flags.append(step_check(current, step))
            current = step.values[-1]
        checked = scalar == 0 or point[2] % P == 0 or (table_check(rows) and all(flags))
        if not checked:
            rejected += 1
            continue
        accepted += 1
        zero_cases += int(scalar == 0)
        infinity_cases += int(point[2] % P == 0)
        base = decode(point)
        assert decode(run.point) == multiply(base, scalar)
        if scalar == 0 or base is None:
            continue
        assert [decode(value) for value in rows] == [
            multiply(base, i) for i in range(1, 17)
        ]
        group = multiply(base, run.initial_magnitude)
        assert decode(run.initial) == group
        for step in run.steps:
            selected = multiply(base, -step.magnitude if step.sign else step.magnitude)
            if step.zero_before == 0:
                group = selected
            else:
                for _ in range(5):
                    group = affine_add(group, group)
                if step.magnitude:
                    group = affine_add(group, selected)
            assert decode(step.values[-1]) == group
            published += 1
    assert accepted and rejected and zero_cases and infinity_cases and published
    assert hashes() == before
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(text.encode()).hexdigest(),
        completeScalars=len(cases),
        acceptedGroupCases=accepted,
        excludedDomainCases=rejected,
        zeroScalarCases=zero_cases,
        infinityCases=infinity_cases,
        checkedPublishedPrefixes=published,
        reductionCases=len(reductions),
        pythonRejectedOrders=3,
        csharpRejectedOrders=3,
        hostRoutes=4,
        scope=(
            "Pure deterministic arithmetic: reached local domain, independent "
            "affine group results and manual byte reduction. A rejected domain "
            "is not a claim of incorrect output. No protocol, sampling or "
            "recovery claim."
        ),
    )
    (ROOT / "docs/benchmarks/p256-scalar-group-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(cases)} scalars: {accepted} accepted, {rejected} outside "
        f"the sufficient domain; {published} group prefixes; "
        f"{len(reductions)} reductions across four routes"
    )


if __name__ == "__main__":
    entrypoint(main)
