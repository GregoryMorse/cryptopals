"""Check validated SEA residue reuse in an isolated mathematics-only build."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


CSHARP = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

static int DirectOrder(int p, int a, int b) => 1 + Enumerable.Range(0, p).Sum(x =>
    Enumerable.Range(0, p).Count(y => NumberTheory.Mod(y * y - (x * x * x + a * x + b), p) == 0));

int residueChecks = 0, standaloneRejections = 0;
foreach (int p in new[] { 5, 7 })
foreach (int a in Enumerable.Range(0, p))
foreach (int b in Enumerable.Range(0, p))
{
    if (NumberTheory.Mod(4 * a * a * a + 27 * b * b, p) == 0) continue;
    int trace = p + 1 - DirectOrder(p, a, b);
    foreach (int ell in new[] { 2, 3, 5, 7 })
    {
        if (ell == p) continue;
        int direct = Schoof.TraceModPrime(a, b, p, ell);
        int validated = Schoof.TraceResidue(a, b, p, ell);
        if (direct != validated || direct != NumberTheory.Mod(trace, ell))
            throw new ArithmeticException("Standalone and validated core residue routes disagree.");
        residueChecks++;
    }
}
foreach (var fixture in new[] { (1, 1, 9, 5), (0, 0, 5, 3), (1, 1, 5, 5), (1, 1, 5, 4), (1, 1, 5, 0) })
{
    try { Schoof.TraceResidue(fixture.Item1, fixture.Item2, fixture.Item3, fixture.Item4); }
    catch (ArgumentException) { standaloneRejections++; continue; }
    throw new ArithmeticException("Standalone residue validation was bypassed.");
}

var records = new List<object>();
foreach (var fixture in new[] { (5, 1, 1), (7, 2, 3), (11, 1, 1), (11, 0, 1),
    (11, 1, 0), (13, 2, 3), (13, -11, 16), (101, 2, 3), (1009, 2, 3) })
foreach (bool integerRelation in new[] { false, true })
foreach (bool verified in new[] { false, true })
{
    var (p, a, b) = fixture;
    var result = SeaPointCount.Count(a, b, p, integerRelation: integerRelation,
        verifyObservations: verified);
    if (result.Order != DirectOrder(p, a, b) || result.Trace != p + 1 - result.Order ||
        result.Observations.Any(item => !item.Candidates.Contains((int)NumberTheory.Mod(result.Trace, item.Ell))))
        throw new ArithmeticException("Controller did not return the actual cardinality/trace.");
    if (verified)
    {
        if (result.SchoofCrossChecks != result.Observations.Length || result.PointAttempts != 0 ||
            !SeaPointCount.VerifyCertifiedCount(result) ||
            SeaPointCount.VerifyCertifiedCount(result with { Trace = result.Trace + 1 }) ||
            SeaPointCount.VerifyCertifiedCount(result with { Order = result.Order + 1 }))
            throw new ArithmeticException("Independent certification or tamper rejection failed.");
    }
    else if (result.SchoofCrossChecks != 0)
        throw new ArithmeticException("Unchecked route unexpectedly reports cross-checks.");
    records.Add(new { p, a, b, integerRelation, verified, order = (int)result.Order,
        trace = (int)result.Trace, methods = result.Observations.Select(item => item.Method).ToArray() });
}
foreach (var fixture in new[] { (9, 1, 1), (5, 0, 0) })
{
    try { SeaPointCount.Count(fixture.Item2, fixture.Item3, fixture.Item1); }
    catch (ArgumentException) { continue; }
    throw new ArithmeticException("Controller entry accepted an invalid field/curve.");
}
Console.WriteLine(JsonSerializer.Serialize(new { residueChecks, standaloneRejections, records }));
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=Path('docs/benchmarks/sea-validated-residue-routes.json'))
    parser.add_argument('--work-dir', type=Path, default=Path('outputs/research/sea-observation-validated-residues'))
    options = parser.parse_args()
    target = (ROOT / options.receipt).resolve()
    folder = (ROOT / options.work_dir).resolve()
    if not target.is_relative_to(ROOT) or not folder.is_relative_to(ROOT):
        raise ValueError('Receipt and work directory must be within the repository')
    script_hash = sha256(Path(__file__).read_bytes()).hexdigest()
    dependencies = {'scripts/_common.py': sha256((ROOT / 'scripts/_common.py').read_bytes()).hexdigest()}
    started = time.monotonic()
    folder.mkdir(parents=True, exist_ok=True)
    sources = [ROOT / p for p in (
        "CSharp/Shared/Entropy.cs", "CSharp/Shared/Reliability.cs", "CSharp/Set5/Arithmetic.cs",
        "CSharp/Set8/NumberTheory.cs", "CSharp/Set8/EllipticCurve.cs", "CSharp/Set8/OrderCertificate.cs",
        "CSharp/Set8/PrimeField.cs", "CSharp/Set8/SchoofPrimes.cs", "CSharp/Set8/Schoof.cs",
        "CSharp/Set8/EtaModular.cs",
    )] + sorted((ROOT / "CSharp/Set8").glob("Sea*.cs"))
    assert len(sources) == len(set(sources))
    assert all(p.is_file() and "Solution" not in p.name for p in sources)
    hashes = {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in sources}
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {
        "OutputType": "Exe", "TargetFramework": "net10.0", "ImplicitUsings": "enable",
        "Nullable": "enable", "TreatWarningsAsErrors": "true", "EnableDefaultCompileItems": "false",
        "UseSharedCompilation": "false", "BuildInParallel": "false",
    }.items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, "ItemGroup")
    ET.SubElement(items, "Compile", Include="Program.cs")
    for source in sources:
        ET.SubElement(items, "Compile", Include=str(source))
    project_path = folder / "Mathematics.csproj"
    ET.ElementTree(project).write(project_path, encoding="utf-8")
    (folder / "Program.cs").write_text(CSHARP, encoding="utf8")
    environment = tool_environment()
    environment["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"] = "1"
    environment["DOTNET_GENERATE_ASPNET_CERTIFICATE"] = "false"
    environment["DOTNET_NOLOGO"] = "1"
    environment["APPDATA"] = str(folder / "appdata")
    Path(environment["APPDATA"]).mkdir(exist_ok=True)
    commands = [
        ["dotnet", "restore", str(project_path), "--configfile", str(ROOT / "CSharp/NuGet.Config")],
        ["dotnet", "build", "--no-restore", str(project_path), "-m:1"],
        ["dotnet", str(folder / "bin/Debug/net10.0/Mathematics.dll")],
    ]
    run = None
    for index, command in enumerate(commands):
        run = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True,
                             text=True, encoding="utf8", timeout=900)
        (folder / f"stage-{index}.log").write_text(run.stdout + run.stderr, encoding="utf8")
        if run.returncode:
            raise RuntimeError((run.stdout + run.stderr)[-12000:])
    native = json.loads(run.stdout)
    sys.path.insert(0, str(ROOT))
    from Python.Set8.sea import count_points_sea, verify_certified_count

    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT / 'Python') and path.suffix == '.py':
                assert 'Solution' not in path.name
                hashes[path.relative_to(ROOT).as_posix()] = sha256(path.read_bytes()).hexdigest()
    for row in native["records"]:
        result = count_points_sea(row["a"], row["b"], row["p"],
                                  integer_relation=row["integerRelation"],
                                  verify_observations=row["verified"])
        assert result.order == row["order"] and result.trace == row["trace"]
        assert [item.method for item in result.observations] == row["methods"]
        if row["verified"]:
            assert verify_certified_count(result)
    assert all(sha256((ROOT / p).read_bytes()).hexdigest() == h for p, h in hashes.items())
    assert sha256(Path(__file__).read_bytes()).hexdigest() == script_hash
    assert all(sha256((ROOT / p).read_bytes()).hexdigest() == h for p, h in dependencies.items())
    receipt = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
        "scope": "Validated SEA core reuse; isolated mathematics-only C# build plus Python parity. No challenge 57 sources or global runner are compiled.",
        "sourceSha256": hashes,
        "scriptSha256": script_hash, "checkerDependenciesSha256": dependencies,
        "native": native, "pythonControllerCases": len(native["records"]),
        "seconds": round(time.monotonic() - started, 3),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"passed": True, "residueChecks": native["residueChecks"],
                      "controllerCasesPerHost": len(native["records"]),
                      "standaloneRejections": native["standaloneRejections"]}))


if __name__ == "__main__":
    entrypoint(main)
