"""Check manual/reference integer roots and subgroup widths in both hosts."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from math import isqrt
from pathlib import Path
from unittest.mock import patch

from _common import ROOT, entrypoint

SOURCES = (
    "Python/Set8/number_theory.py",
    "Python/Set8/ec_bounded_log.py",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/OrderCertificate.cs",
    "CSharp/Cryptopals.Education.csproj",
    "lean/ManualIntegerSquareRoot.lean",
    "scripts/check_integer_square_root_routes.py",
    "tests/test_integer_square_root.py",
)

PROGRAM = r"""using System.Numerics;
using System.Reflection;
using System.Text.Json;

Assembly assembly = Assembly.LoadFrom(Path.GetFullPath(args[0]));
const BindingFlags flags = BindingFlags.Public | BindingFlags.NonPublic |
    BindingFlags.Static;
Type certificates = assembly.GetType("Cryptopals.Set8.OrderCertificates", true)!;
Type arithmetic = assembly.GetType("Cryptopals.Set8.NumberTheory", true)!;
MethodInfo manual = certificates.GetMethod("IntegerSqrtManual", flags)!;
MethodInfo reference = certificates.GetMethod("IntegerSqrt", flags)!;
MethodInfo bsgs = arithmetic.GetMethod("BabyStepGiantStep", flags)!;
BigInteger Root(MethodInfo method, BigInteger value) =>
    (BigInteger)method.Invoke(null, [value])!;
BigInteger Log(BigInteger basis, BigInteger target, int order,
    BigInteger prime, bool manualRoute) =>
    (BigInteger)bsgs.Invoke(null, [basis, target, order, prime, manualRoute])!;
bool Rejects(Action action)
{
    try { action(); return false; }
    catch (TargetInvocationException error)
        when (error.InnerException is ArgumentException) { return true; }
}
string[] values = JsonSerializer.Deserialize<string[]>(File.ReadAllText(args[1]))!;
foreach (string text in values)
{
    BigInteger value = BigInteger.Parse(text), root = Root(manual, value);
    if (root != Root(reference, value) || root * root > value ||
        (root + 1) * (root + 1) <= value)
        throw new InvalidOperationException("Integer-root mismatch.");
}
int logCases = 0;
foreach ((int basis, int prime, int order) in
    new[] { (2, 101, 100), (2, 7, 3), (2, 3, 2), (1, 101, 1) })
{
    foreach (int exponent in new HashSet<int> { 0, Math.Min(1, order - 1), order - 1 })
    {
        BigInteger target = BigInteger.ModPow(basis, exponent, prime);
        if (Log(basis, target, order, prime, false) != exponent ||
            Log(basis, target, order, prime, true) != exponent)
            throw new InvalidOperationException("Finite group-search mismatch.");
        logCases++;
    }
}
if (!Rejects(() => Root(manual, -1)) ||
    !Rejects(() => Log(2, 1, 0, 101, false)) || !Rejects(() => Log(2, 1, 0, 101, true)))
    throw new InvalidOperationException("Invalid integer input was accepted.");
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, rootCases = values.Length, logCases, invalidInputs = 3 }));
"""


def run(*arguments: str | Path) -> str:
    result = subprocess.run(
        [str(argument) for argument in arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])
    return result.stdout


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import number_theory as arithmetic

    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    cases = list(range(4097))
    for root in (2**16 - 1, 2**31 - 1, 2**64 + 1, 2**128 - 1, 2**256 + 123):
        cases.extend((root * root - 1, root * root, root * root + 1))
    for value in cases:
        result = arithmetic.integer_sqrt_manual(value)
        assert result == isqrt(value)
        assert result * result <= value < (result + 1) * (result + 1)
    log_cases = 0
    for base, prime, order in ((2, 101, 100), (2, 7, 3), (2, 3, 2), (1, 101, 1)):
        for exponent in {0, min(1, order - 1), order - 1}:
            target = pow(base, exponent, prime)
            assert (
                arithmetic.baby_step_giant_step(base, target, order, prime) == exponent
            )
            with patch.object(
                arithmetic, "isqrt", side_effect=AssertionError("native root")
            ):
                assert (
                    arithmetic.baby_step_giant_step(
                        base, target, order, prime, manual=True
                    )
                    == exponent
                )
            log_cases += 1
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
    work = ROOT / "outputs/research/mathematics/integer-root-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(PROGRAM, encoding="utf-8")
    project = work / "IntegerRootRoutes.csproj"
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
    vectors = work / "integer-roots.json"
    vectors.write_text(json.dumps([str(value) for value in cases]), encoding="utf-8")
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
        "rootCases": len(cases),
        "logCases": log_cases,
        "invalidInputs": 3,
    }
    assert sha256(assembly.read_bytes()).hexdigest() == assembly_hash
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "sourceSha256": pins,
        "testedAssemblySha256": assembly_hash,
        "vectorsSha256": sha256(vectors.read_bytes()).hexdigest(),
        "harnessSourceSha256": sha256(PROGRAM.encode()).hexdigest(),
        "pythonRootCases": len(cases),
        "pythonLogCases": log_cases,
        "manualPythonNativeRootExcluded": True,
        "csharp": csharp,
        "scope": "Runtime parity and squared-boundary checks for both hosts' "
        "manual/reference roots "
        "and finite group-search widths, including rejection controls. "
        "This receipt is test evidence; universal Newton correctness "
        "is a separate Lean theorem.",
    }
    (ROOT / "docs/benchmarks/integer-square-root-host-routes.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"PASS both hosts: {len(cases)} root values, {log_cases} group-search cases")


if __name__ == "__main__":
    entrypoint(main)
