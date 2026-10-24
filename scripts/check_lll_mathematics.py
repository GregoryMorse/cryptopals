"""Check exact rational operations, rounding and LLL traces in both hosts."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING

from _common import ROOT, entrypoint

if TYPE_CHECKING:
    from Python.Set8.rational import Rational

SOURCES = (
    "CSharp/Set8/Lattice.cs",
    "CSharp/Cryptopals.Education.csproj",
    "Python/Set8/rational.py",
    "Python/Set8/lattice.py",
    "lean/LllRationalPair62.lean",
    "lean/LllRationalNormalization62.lean",
    "lean/LllNearestInteger62.lean",
    "scripts/check_lll_mathematics.py",
    "tests/test_lll_mathematics.py",
)

PROGRAM = r"""using System.Linq.Expressions;
using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[1]));
JsonElement data = document.RootElement;
const BindingFlags flags = BindingFlags.Public | BindingFlags.NonPublic |
    BindingFlags.Static;
Type definition = assembly.GetType("Cryptopals.Set8.Rational`1", true)!;
Type lattice = assembly.GetType("Cryptopals.Set8.Lattice", true)!;
Type stepType = assembly.GetType("Cryptopals.Set8.LllStep", true)!;
MethodInfo reduce = lattice.GetMethod("Reduce", flags)!;
MethodInfo isReduced = lattice.GetMethod("IsReduced", flags)!;
bool Rejects(Action action, Type exception)
{
    try { action(); return false; }
    catch (TargetInvocationException error) when
        (error.InnerException is not null &&
         exception.IsInstanceOfType(error.InnerException))
        { return true; }
}
string Text(object value, string property) =>
    value.GetType().GetProperty(property)!.GetValue(value)!.ToString()!;
string Pair(object value) =>
    Text(value, "Numerator") + "/" + Text(value, "Denominator");
BigInteger[][] Matrix(JsonElement value) => value.EnumerateArray().Select(row =>
    row.EnumerateArray().Select(x => BigInteger.Parse(x.GetString()!)).ToArray())
    .ToArray();
string MatrixText(BigInteger[][] matrix) =>
    string.Join(";", matrix.Select(row => string.Join(",", row)));
int rationalCases = 0, matrixCases = 0, rejected = 0;
foreach (bool manual in new[] { false, true })
{
    Type policy = assembly.GetType("Cryptopals.Set8." +
        (manual ? "ManualRationalGcd" : "ReferenceRationalGcd"), true)!;
    Type rational = definition.MakeGenericType(policy);
    object Make(string n, string d) => Activator.CreateInstance(rational,
        [BigInteger.Parse(n), BigInteger.Parse(d)])!;
    object Op(string name, params object[] values) =>
        rational.GetMethod(name, flags)!.Invoke(null, values)!;
    foreach (JsonElement item in data.GetProperty("rationals").EnumerateArray())
    {
        object left = Make(item.GetProperty("n").GetString()!,
            item.GetProperty("d").GetString()!);
        object right = Make(item.GetProperty("rn").GetString()!,
            item.GetProperty("rd").GetString()!);
        if (Pair(left) != item.GetProperty("value").GetString() ||
            Op("Round", left).ToString() != item.GetProperty("round").GetString())
            throw new InvalidOperationException("Normalization/rounding mismatch.");
        foreach ((string operation, string field) in new[] {
            ("op_Addition", "add"), ("op_Subtraction", "sub"), ("op_Multiply", "mul") })
            if (Pair(Op(operation, left, right)) !=
                item.GetProperty(field).GetString())
                throw new InvalidOperationException(
                    "Rational arithmetic mismatch: " + field);
        if ((bool)Op("op_LessThan", left, right) !=
                item.GetProperty("less").GetBoolean() ||
            (bool)Op("op_Equality", left, right) !=
                item.GetProperty("equal").GetBoolean())
            throw new InvalidOperationException("Rational comparison mismatch.");
        if (item.GetProperty("div").ValueKind == JsonValueKind.Null)
        {
            if (!Rejects(() => Op("op_Division", left, right),
                typeof(DivideByZeroException)))
                throw new InvalidOperationException("Rational zero division accepted.");
            rejected++;
        }
        else if (Pair(Op("op_Division", left, right)) !=
            item.GetProperty("div").GetString())
            throw new InvalidOperationException("Rational division mismatch.");
        rationalCases++;
    }
    if (!Rejects(() => Make("1", "0"), typeof(DivideByZeroException)))
        throw new InvalidOperationException("Zero denominator accepted.");
    rejected++;
    foreach (JsonElement item in data.GetProperty("matrices").EnumerateArray())
    {
        List<object> steps = [];
        ParameterExpression step = Expression.Parameter(stepType);
        Delegate trace = Expression.Lambda(typeof(Action<>).MakeGenericType(stepType),
            Expression.Call(Expression.Constant(steps),
                typeof(List<object>).GetMethod("Add")!,
                Expression.Convert(step, typeof(object))), step).Compile();
        BigInteger[][] original = Matrix(item.GetProperty("basis"));
        BigInteger[][] result =
            (BigInteger[][])reduce.Invoke(null, [original, trace, manual])!;
        string[] actualSteps = steps.Select(s => Text(s, "IsSwap") == "True" ?
            "S:" + Text(s, "Row") : "R:" + Text(s, "Row") + ":" +
            Text(s, "Previous") + ":" + Text(s, "Multiple")).ToArray();
        string[] expectedSteps = item.GetProperty("steps").EnumerateArray()
            .Select(x => x.GetString()!).ToArray();
        if (MatrixText(result) != MatrixText(Matrix(item.GetProperty("reduced"))) ||
            !actualSteps.SequenceEqual(expectedSteps) ||
            !(bool)isReduced.Invoke(null, [result, manual])!)
            throw new InvalidOperationException(
                "LLL matrix/trace/reducedness mismatch.");
        if (MatrixText(original) != MatrixText(Matrix(item.GetProperty("basis"))))
            throw new InvalidOperationException("LLL mutated its input matrix.");
        matrixCases++;
    }
    foreach (JsonElement item in data.GetProperty("invalidMatrices").EnumerateArray())
    {
        if (!Rejects(() => reduce.Invoke(null, [Matrix(item), null, manual]),
            typeof(ArgumentException)))
            throw new InvalidOperationException("Invalid matrix accepted.");
        rejected++;
    }
}
Console.WriteLine(JsonSerializer.Serialize(
    new { passed = true, rationalCases, matrixCases, rejected }));
"""


def pair(value: Fraction | Rational) -> str:
    return f"{value.numerator}/{value.denominator}"


def matrix_cases() -> list[list[list[int]]]:
    cases = [
        [[1]],
        [[0, 2]],
        [[1, 1], [1, -1]],
        [[19, 7], [11, 4]],
        [[1, 1, 1], [-1, 0, 2], [3, 5, 6]],
        [[100, 1, 0], [1, 100, 0], [0, 1, 100]],
    ]
    for seed in range(1, 19):
        basis = [[seed + 1, 0, 0], [seed * 3, seed + 2, 0], [1, -seed, seed + 3]]
        basis[0] = [x + 17 * y for x, y in zip(basis[0], basis[2], strict=True)]
        basis[0], basis[2] = basis[2], basis[0]
        cases.append(basis)
    for seed in range(1, 5):
        cases.append([[seed, 2, 1, 0], [3, -seed, 0, 1]])
    return cases


def run(*arguments: str | Path) -> str:
    result = subprocess.run(
        [str(value) for value in arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])
    return result.stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--published-matrix",
        action="store_true",
        help="also reproduce the pinned 22-dimensional, 15,417-step matrix receipt",
    )
    options = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    from Python.Set8.lattice import (
        SizeReduction,
        is_lll_reduced,
        lll_reduce,
        nearest_integer,
    )
    from Python.Set8.rational import Rational

    source_names = SOURCES + (
        ("docs/benchmarks/lll62-trace.json",) if options.published_matrix else ()
    )
    pins = {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in source_names
    }
    raw = [(n, d) for n in range(-32, 33) for d in range(-12, 13) if d]
    for bits in (63, 127, 256, 513):
        for sign in (-1, 1):
            for offset in (-1, 0, 1):
                raw.append((sign * ((1 << bits) + offset), -(1 << (bits // 2))))
    rationals = []
    zero_divisions = 0
    for index, (n, d) in enumerate(raw):
        rn, rd = index % 23 - 11, index % 17 + 1
        left, right = Fraction(n, d), Fraction(rn, rd)
        rounded = (2 * abs(left.numerator) + left.denominator) // (2 * left.denominator)
        rounded *= -1 if left < 0 else 1
        a, b = Rational(n, d), Rational(rn, rd)
        assert pair(a) == pair(left) and nearest_integer(a) == rounded
        assert abs(left - rounded) <= Fraction(1, 2)
        assert (a < b) == (left < right) and (a == b) == (left == right)
        operations = {"add": a + b, "sub": a - b, "mul": a * b}
        expected = {"add": left + right, "sub": left - right, "mul": left * right}
        assert all(
            pair(value) == pair(expected[name]) for name, value in operations.items()
        )
        if right:
            assert pair(a / b) == pair(left / right)
        else:
            try:
                a / b
            except ZeroDivisionError:
                pass
            else:
                raise AssertionError("Python rational zero division accepted")
            zero_divisions += 1
        rationals.append(
            {
                "n": str(n),
                "d": str(d),
                "rn": str(rn),
                "rd": str(rd),
                "value": pair(left),
                "round": str(rounded),
                **{name: pair(value) for name, value in expected.items()},
                "div": pair(left / right) if right else None,
                "less": left < right,
                "equal": left == right,
            }
        )
    matrices = []
    bases = matrix_cases()
    published = None
    if options.published_matrix:
        published = json.loads((ROOT / "docs/benchmarks/lll62-trace.json").read_text())
        bases.append([[int(x) for x in row] for row in published["basis"]])
    for basis in bases:
        reference_steps, manual_steps = [], []
        if len(basis) == 22:
            print("Checking published matrix: Python reference", flush=True)
        reference = lll_reduce(basis, trace=reference_steps.append)
        if len(basis) == 22:
            print("Checking published matrix: Python manual", flush=True)
        manual = lll_reduce(basis, trace=manual_steps.append, manual=True)
        assert reference == manual and reference_steps == manual_steps
        assert is_lll_reduced(manual, manual=True)
        steps = [
            f"R:{s.row}:{s.previous}:{s.multiple}"
            if isinstance(s, SizeReduction)
            else f"S:{s.row}"
            for s in manual_steps
        ]
        matrices.append(
            {
                "basis": [[str(x) for x in row] for row in basis],
                "reduced": [[str(x) for x in row] for row in manual],
                "steps": steps,
            }
        )
    if published is not None:
        expected_steps = [
            f"R:{row}:{previous}:{multiple}" if kind == "R" else f"S:{row}"
            for kind, row, previous, multiple in published["steps"]
        ]
        assert matrices[-1]["steps"] == expected_steps
        assert matrices[-1]["reduced"] == published["reduced"]
        print("Published matrix matches; checking both compiled C# routes", flush=True)
    invalid = [[], [[]], [[1, 2], [1]], [[0, 0]], [[1, 2], [2, 4]]]
    for basis in invalid:
        for manual in (False, True):
            try:
                lll_reduce(basis, manual=manual)
            except ValueError:
                pass
            else:
                raise AssertionError("Python invalid basis accepted")
    run(
        "dotnet",
        "build",
        ROOT / "CSharp/Cryptopals.Education.csproj",
        "--no-restore",
        "-p:UseSharedCompilation=false",
        "-v:q",
    )
    assembly = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    assembly_hash = sha256(assembly.read_bytes()).hexdigest()
    work = ROOT / "outputs/research/mathematics/lll-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(PROGRAM, encoding="utf-8")
    project = work / "LllMathematics.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<UseSharedCompilation>false</UseSharedCompilation><NuGetAudit>false</NuGetAudit>"
        "</PropertyGroup></Project>",
        encoding="utf-8",
    )
    (work / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf-8",
    )
    vectors = work / "vectors.json"
    vectors.write_text(
        json.dumps(
            {
                "rationals": rationals,
                "matrices": matrices,
                "invalidMatrices": [
                    [[str(x) for x in row] for row in basis] for basis in invalid
                ],
            }
        ),
        encoding="utf-8",
    )
    run(
        "dotnet",
        "restore",
        project,
        "--configfile",
        work / "NuGet.Config",
        "--verbosity",
        "quiet",
    )
    output = run(
        "dotnet",
        "run",
        "--project",
        project,
        "--verbosity",
        "quiet",
        "--no-restore",
        "--no-launch-profile",
        "--",
        assembly,
        vectors,
    )
    csharp = json.loads(output.strip().splitlines()[-1])
    assert csharp == {
        "passed": True,
        "rationalCases": 2 * len(raw),
        "matrixCases": 2 * len(matrices),
        "rejected": 2 * (zero_divisions + 1 + len(invalid)),
    }
    assert sha256(assembly.read_bytes()).hexdigest() == assembly_hash
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == value
        for name, value in pins.items()
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "sourceSha256": pins,
        "testedAssemblySha256": assembly_hash,
        "vectorsSha256": sha256(vectors.read_bytes()).hexdigest(),
        "harnessSourceSha256": sha256(PROGRAM.encode()).hexdigest(),
        "pythonRationalCases": len(raw),
        "pythonMatrixCases": len(matrices),
        "pythonTraceSteps": sum(len(item["steps"]) for item in matrices),
        "pythonInvalidMatrixCases": 2 * len(invalid),
        "includesPublishedMatrix": options.published_matrix,
        "csharp": csharp,
        "scope": "Exact rational normalization/arithmetic/rounding and full finite LLL "
        "trace/reducedness parity across manual/reference Python and compiled C#. "
        "When includesPublishedMatrix is true, the pinned 22-dimensional matrix's "
        "15,417 steps are also reproduced in all four routes. Runtime evidence "
        "is separate from universal Lean proofs and general LLL correctness.",
    }
    (ROOT / "docs/benchmarks/lll-mathematics-host-routes.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"PASS both hosts/routes: {len(raw)} rational cases, "
        f"{len(matrices)} exact LLL traces"
    )


if __name__ == "__main__":
    entrypoint(main)
