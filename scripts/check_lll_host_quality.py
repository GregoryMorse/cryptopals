"""Check the Python and C# LLL mathematics on bounded integer matrices."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, product
from math import isqrt, prod
from pathlib import Path

from _common import ROOT, tool_environment


DELTA = Fraction(99, 100)
HALF = Fraction(1, 2)
ALPHA = 1 / (DELTA - HALF**2)
SOURCES = (
    "Python/Set8/lattice.py",
    "Python/Set8/rational.py",
    "CSharp/Set8/Lattice.cs",
    "scripts/check_lll_host_quality.py",
)

PROGRAM = r"""
using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

static BigInteger[][] Matrix(JsonElement data) => data.EnumerateArray()
    .Select(row => row.EnumerateArray().Select(value => new BigInteger(value.GetInt32())).ToArray())
    .ToArray();

static LllStep Step(JsonElement row) =>
    new(row[0].GetBoolean(), row[1].GetInt32(), row[2].GetInt32(), row[3].GetInt32());

using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[0]));
int checkedRoutes = 0;
foreach (JsonElement item in document.RootElement.EnumerateArray())
{
    BigInteger[][] basis = Matrix(item.GetProperty("input"));
    BigInteger[][] expected = Matrix(item.GetProperty("output"));
    LllStep[] trace = item.GetProperty("trace").EnumerateArray().Select(Step).ToArray();
    foreach (bool manual in new[] { false, true })
    {
        List<LllStep> actualTrace = new();
        BigInteger[][] actual = Lattice.Reduce(basis, actualTrace.Add, manual);
        if (actual.Length != expected.Length ||
            !actual.Zip(expected).All(rows => rows.First.SequenceEqual(rows.Second)) ||
            !actualTrace.SequenceEqual(trace) || !Lattice.IsReduced(actual, manual))
            throw new InvalidOperationException($"Reduction mismatch at route {checkedRoutes}.");
        checkedRoutes++;
    }
    if (!basis.Zip(Matrix(item.GetProperty("input"))).All(rows => rows.First.SequenceEqual(rows.Second)))
        throw new InvalidOperationException("Reduction changed its input.");
}
foreach (bool manual in new[] { false, true })
{
    try
    {
        Lattice.Reduce(Array.Empty<BigInteger[]>(), manual: manual);
        throw new InvalidOperationException("Empty basis was accepted.");
    }
    catch (ArgumentException) { }
}
Console.WriteLine(JsonSerializer.Serialize(new { checkedRoutes, emptyBasisRejections = 2 }));
"""


def dot(left, right):
    return sum(a * b for a, b in zip(left, right, strict=True))


def determinant(rows: list[list[int]]) -> int:
    """Exact determinant on the rank-one to rank-three fixture domain."""
    if len(rows) == 1:
        return rows[0][0]
    if len(rows) == 2:
        return rows[0][0] * rows[1][1] - rows[0][1] * rows[1][0]
    first, second, third = rows
    return (
        first[0] * (second[1] * third[2] - second[2] * third[1])
        - first[1] * (second[0] * third[2] - second[2] * third[0])
        + first[2] * (second[0] * third[1] - second[1] * third[0])
    )


def volume_squared(basis: list[list[int]]) -> int:
    return determinant([[dot(left, right) for right in basis] for left in basis])


def exact_minima(basis: list[list[int]]) -> list[int]:
    """Enumerate the ball containing the input basis and take its first rank increases."""
    rank, dimension = len(basis), len(basis[0])
    for columns in combinations(range(dimension), rank):
        projection = [[row[column] for column in columns] for row in basis]
        divisor = determinant(projection)
        if divisor:
            break
    else:
        raise ValueError("Expected an independent basis")
    radius = max(dot(row, row) for row in basis)
    side = range(-isqrt(radius), isqrt(radius) + 1)
    candidates = []
    for point in product(side, repeat=dimension):
        squared = dot(point, point)
        if not 0 < squared <= radius:
            continue
        projected = [point[column] for column in columns]
        numerators = [
            determinant(projection[:index] + [projected] + projection[index + 1:])
            for index in range(rank)
        ]
        if any(numerator % divisor for numerator in numerators):
            continue
        if dimension != rank and any(
            sum(weight * row[column] for weight, row in zip(numerators, basis, strict=True))
            != divisor * point[column]
            for column in range(dimension)
        ):
            continue
        candidates.append((squared, list(point)))
    independent = []
    minima = []
    for squared, point in sorted(candidates):
        if volume_squared([*independent, point]):
            independent.append(point)
            minima.append(squared)
            if len(minima) == rank:
                return minima
    raise AssertionError("The ball must contain a basis")


def orthogonal_geometry(basis: list[list[int]]) -> tuple[list[list[Fraction]], list[Fraction]]:
    orthogonal: list[list[Fraction]] = []
    coefficients: list[list[Fraction]] = []
    norms: list[Fraction] = []
    for original in basis:
        row = [dot(original, vector) / squared for vector, squared in zip(orthogonal, norms, strict=True)]
        residual = [
            Fraction(value) - sum(weight * vector[column] for weight, vector in zip(row, orthogonal, strict=True))
            for column, value in enumerate(original)
        ]
        coefficients.append(row)
        norms.append(dot(residual, residual))
        orthogonal.append(residual)
    return coefficients, norms


def passes_lovasz(coefficients: list[list[Fraction]], norms: list[Fraction], index: int) -> bool:
    return norms[index] >= (DELTA - coefficients[index][index - 1] ** 2) * norms[index - 1]


def recomputed_reduction(basis: list[list[int]]):
    """Recompute projections after every operation instead of updating the stored state."""
    current = [row[:] for row in basis]
    coefficients, norms = orthogonal_geometry(current)
    index, iterations, half_ties = 1, 0, 0
    trace = []
    while index < len(current):
        iterations += 1
        for previous in range(index - 1, -1, -1):
            coefficient = coefficients[index][previous]
            half_ties += abs(coefficient) == HALF
            multiple = int(coefficient - HALF if coefficient < 0 else coefficient + HALF)
            if multiple:
                current[index] = [
                    x - multiple * y for x, y in zip(current[index], current[previous], strict=True)
                ]
                trace.append((False, index, previous, multiple))
                coefficients, norms = orthogonal_geometry(current)
        if passes_lovasz(coefficients, norms, index):
            index += 1
        else:
            current[index], current[index - 1] = current[index - 1], current[index]
            trace.append((True, index, 0, 0))
            coefficients, norms = orthogonal_geometry(current)
            index = max(1, index - 1)
    return current, trace, iterations, half_ties


def integer_bases():
    for rank, entries in ((1, range(-3, 4)), (2, range(-3, 4)), (3, range(-1, 2))):
        for values in product(entries, repeat=rank * rank):
            basis = [list(values[start:start + rank]) for start in range(0, len(values), rank)]
            if determinant(basis):
                yield basis
    yield [[-1, 2]]
    yield [[2, 1, 0], [0, 1, 3]]
    yield [[2, 0, 0, 0], [0, 2, 1, 0], [0, 0, 0, 3]]


def check_csharp(cases: bytes) -> dict[str, int]:
    scratch = (ROOT / "outputs/research/mathematics").resolve()
    assert scratch.is_relative_to(ROOT.resolve())
    with tempfile.TemporaryDirectory(prefix="lll-quality-host-", dir=scratch) as temporary:
        work = Path(temporary)
        assert work.resolve().is_relative_to(scratch)
        (work / "Program.cs").write_text(PROGRAM, encoding="utf-8")
        (work / "cases.json").write_bytes(cases)
        project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
        settings = ET.SubElement(project, "PropertyGroup")
        for name, value in {
            "OutputType": "Exe", "TargetFramework": "net10.0", "ImplicitUsings": "enable",
            "Nullable": "enable", "TreatWarningsAsErrors": "true", "EnableDefaultCompileItems": "false",
            "UseSharedCompilation": "false", "NuGetAudit": "false",
        }.items():
            ET.SubElement(settings, name).text = value
        items = ET.SubElement(project, "ItemGroup")
        ET.SubElement(items, "Compile", Include="Program.cs")
        ET.SubElement(items, "Compile", Include=str(ROOT / "CSharp/Set8/Lattice.cs"))
        project_path = work / "LllQuality.csproj"
        ET.ElementTree(project).write(project_path, encoding="utf-8")
        (work / "NuGet.Config").write_text(
            "<configuration><packageSources><clear /></packageSources></configuration>", encoding="utf-8"
        )
        env = tool_environment()
        subprocess.run(
            ["dotnet", "restore", str(project_path), "--configfile", str(work / "NuGet.Config"), "--verbosity", "quiet"],
            cwd=work, env=env, check=True,
        )
        run = subprocess.run(
            ["dotnet", "run", "--project", str(project_path), "--no-restore", "--no-launch-profile",
             "--verbosity", "quiet", "--", str(work / "cases.json")],
            cwd=work, env=env, capture_output=True, text=True, encoding="utf-8",
        )
        if run.returncode:
            raise RuntimeError((run.stdout + run.stderr).strip())
        return json.loads(run.stdout.strip().splitlines()[-1])


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.lattice import Swap, is_lll_reduced, lll_reduce

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    matrices = []
    strict_inputs = tie_inputs = retreats = max_iterations = 0
    for basis in integer_bases():
        rank = len(basis)
        expected, trace, iterations, half_ties = recomputed_reduction(basis)
        coeff, norms = orthogonal_geometry(basis)
        strict = all(abs(value) < HALF for row in coeff for value in row)
        if strict and all(passes_lovasz(coeff, norms, i) for i in range(1, rank)):
            assert expected == basis and trace == [] and iterations == rank - 1
            strict_inputs += 1
        tie_inputs += half_ties > 0
        retreats += sum(swap and row > 1 for swap, row, _, _ in trace)
        assert iterations == rank - 1 + sum(
            1 + (row > 1) for swap, row, _, _ in trace if swap
        )
        max_iterations = max(max_iterations, iterations)

        minima = exact_minima(basis)
        factors = [
            1 + sum((ALPHA**power for power in range(1, i + 1)), Fraction()) / 4
            for i in range(rank)
        ]
        squared_lengths = [dot(row, row) for row in expected]
        assert volume_squared(expected) == volume_squared(basis)
        assert prod(squared_lengths) <= prod(factors) * volume_squared(basis)
        for i, squared in enumerate(squared_lengths):
            assert squared <= factors[i] * ALPHA ** (rank - 1 - i) * minima[i]
        frozen = [row[:] for row in basis]
        for manual in (False, True):
            steps = []
            actual = lll_reduce(basis, trace=steps.append, manual=manual)
            actual_trace = [
                (True, step.row, 0, 0) if isinstance(step, Swap)
                else (False, step.row, step.previous, step.multiple)
                for step in steps
            ]
            assert actual == expected and actual_trace == trace and is_lll_reduced(actual, manual=manual)
        assert frozen == basis
        matrices.append({"input": basis, "output": expected, "trace": trace})

    for manual in (False, True):
        try:
            lll_reduce([], manual=manual)
        except ValueError:
            pass
        else:
            raise AssertionError("Empty basis was accepted")
    assert strict_inputs and tie_inputs and retreats
    payload = json.dumps(matrices, separators=(",", ":")).encode("ascii")
    print(f"Checked {len(matrices)} Python matrices. Running the standalone C# lattice source.", flush=True)
    csharp = check_csharp(payload)
    assert csharp == {"checkedRoutes": 2 * len(matrices), "emptyBasisRejections": 2}
    assert all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in pins.items())
    print(json.dumps({
        "passed": True, "matrices": len(matrices), "routeRuns": 4 * len(matrices),
        "strictInputs": strict_inputs, "halfTieInputs": tie_inputs, "backwardSwaps": retreats,
        "maxRecomputedIterations": max_iterations, "emptyBasisRejections": 4,
        "caseTranscriptSha256": sha256(payload).hexdigest(), "sourceSha256": pins,
    }))


if __name__ == "__main__":
    main()
