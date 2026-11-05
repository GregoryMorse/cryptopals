"""Check manual field-test arithmetic and bounded entropy consumption in isolation."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


VALUES = [0, 1, 2, 37, 41, 73, 341550071728321, 3825123056546413051,
          (1 << 64) - 59, (1 << 127) - 1, (1 << 127) + 1,
          ((1 << 89) - 1) * ((1 << 107) - 1)]

CSHARP = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals;
using Cryptopals.Set5;

var records = new List<object>();
foreach (string raw in JsonSerializer.Deserialize<string[]>(File.ReadAllText(args[0]))!)
foreach (string mode in new[] { "zero", "reject", "last" })
foreach (bool manual in new[] { false, true })
{
    var entropy = new PatternEntropy(mode);
    string status;
    try { status = Arithmetic.IsProbablePrime(BigInteger.Parse(raw), entropy: entropy, manual: manual) ? "accept" : "reject"; }
    catch (InvalidOperationException error) when (error.Message.Contains("reliability budget")) { status = "exhausted"; }
    records.Add(new { value = raw, mode, manual, status, calls = entropy.Calls,
        bytes = entropy.ReadBytes, widths = entropy.Widths.Order().ToArray() });
}
Console.WriteLine(JsonSerializer.Serialize(records));

sealed class PatternEntropy(string mode) : IEntropy
{
    public int Calls { get; private set; }
    public int ReadBytes { get; private set; }
    public HashSet<int> Widths { get; } = [];
    public byte[] Bytes(int count)
    {
        Calls++; ReadBytes += count; Widths.Add(count);
        byte digit = mode == "reject" || mode == "last" && Calls < 256 ? (byte)255 : (byte)0;
        return Enumerable.Repeat(digit, count).ToArray();
    }
    public int Below(int bound) => throw new InvalidOperationException("Unexpected entropy convenience route.");
}
"""


class PatternEntropy:
    def __init__(self, mode: str):
        self.mode, self.calls, self.read_bytes, self.widths = mode, 0, 0, set()

    def bytes(self, count: int) -> bytes:
        self.calls += 1
        self.read_bytes += count
        self.widths.add(count)
        digit = 255 if self.mode == "reject" or self.mode == "last" and self.calls < 256 else 0
        return bytes([digit]) * count


def reference(n: int, entropy: PatternEntropy) -> str:
    """Strong-witness equations evaluated independently with reference pow."""
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n in small:
        return "accept"
    if n < 2 or any(n % d == 0 for d in small):
        return "reject"
    shifts = (n - 1 & -(n - 1)).bit_length() - 1
    odd = (n - 1) >> shifts
    fixed = (2, 325, 9375, 28178, 450775, 9780504, 1795265022)
    for index in range(7 if n < 1 << 64 else 80):
        if n < 1 << 64:
            basis = fixed[index]
        else:
            bound = n - 3
            width = (bound.bit_length() + 7) // 8
            for _ in range(256):
                masked = int.from_bytes(entropy.bytes(width), "big") % (1 << bound.bit_length())
                if masked < bound:
                    basis = 2 + masked
                    break
            else:
                return "exhausted"
        basis %= n
        if basis and pow(basis, odd, n) != 1 and not any(
            pow(basis, odd << step, n) == n - 1 for step in range(shifts)
        ):
            return "reject"
    return "accept"


def main() -> None:
    folder = ROOT / "outputs/research/sea-entry-arithmetic"
    folder.mkdir(parents=True, exist_ok=True)
    sources = [ROOT / p for p in ("CSharp/Shared/Entropy.cs", "CSharp/Shared/Reliability.cs",
                                 "CSharp/Set5/Arithmetic.cs")]
    pins = {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in sources}
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0", "ImplicitUsings": "enable",
                       "Nullable": "enable", "TreatWarningsAsErrors": "true", "EnableDefaultCompileItems": "false",
                       "UseSharedCompilation": "false", "BuildInParallel": "false"}.items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, "ItemGroup")
    ET.SubElement(items, "Compile", Include="Program.cs")
    for source in sources:
        ET.SubElement(items, "Compile", Include=str(source))
    project_path = folder / "Mathematics.csproj"
    ET.ElementTree(project).write(project_path, encoding="utf-8")
    (folder / "Program.cs").write_text(CSHARP, encoding="utf8")
    values_path = folder / "values.json"
    values_path.write_text(json.dumps([str(n) for n in VALUES]), encoding="utf8")
    environment = tool_environment()
    environment.update(DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1", DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
                       DOTNET_NOLOGO="1", APPDATA=str(folder / "appdata"))
    Path(environment["APPDATA"]).mkdir(exist_ok=True)
    commands = [["dotnet", "restore", str(project_path), "--configfile", str(ROOT / "CSharp/NuGet.Config")],
                ["dotnet", "build", "--no-restore", str(project_path), "-m:1"],
                ["dotnet", str(folder / "bin/Debug/net10.0/Mathematics.dll"), str(values_path)]]
    for index, command in enumerate(commands):
        run = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True,
                             text=True, encoding="utf8", timeout=600)
        (folder / f"stage-{index}.log").write_text(run.stdout + run.stderr, encoding="utf8")
        if run.returncode:
            raise RuntimeError((run.stdout + run.stderr)[-6000:])
    records = json.loads(run.stdout)
    sys.path.insert(0, str(ROOT))
    from Python.Set5.arithmetic import is_probable_prime
    for row in records:
        expected_entropy = PatternEntropy(row["mode"])
        expected = reference(int(row["value"]), expected_entropy)
        actual_entropy = PatternEntropy(row["mode"])
        try:
            actual = "accept" if is_probable_prime(int(row["value"]), entropy=actual_entropy,
                                                   manual=row["manual"]) else "reject"
        except RuntimeError as error:
            assert "reliability budget" in str(error)
            actual = "exhausted"
        assert actual == row["status"] == expected, row
        assert actual_entropy.calls == row["calls"] == expected_entropy.calls, row
        assert actual_entropy.read_bytes == row["bytes"] == expected_entropy.read_bytes, row
        assert sorted(actual_entropy.widths) == row["widths"] == sorted(expected_entropy.widths), row
    prime_cases = [r for r in records if int(r["value"]) == (1 << 127) - 1]
    assert {r["mode"]: r["calls"] for r in prime_cases} == {"zero": 80, "reject": 256, "last": 335}
    for path in ("Python/Set5/arithmetic.py", "Python/entropy.py", "Python/reliability.py"):
        pins[path] = sha256((ROOT / path).read_bytes()).hexdigest()
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == h for path, h in pins.items())
    receipt = {"recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
               "scope": "Manual/reference field-test arithmetic and exact bounded byte consumption; isolated three-source C# build. No probability or primality-from-Boolean claim.",
               "sourceSha256": pins, "scriptSha256": sha256(Path(__file__).read_bytes()).hexdigest(),
               "casesPerHost": len(records), "records": records}
    target = ROOT / "docs/benchmarks/sea-entry-arithmetic-routes.json"
    target.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"passed": True, "casesPerHost": len(records), "forcedSamplingCalls": [80, 256, 335]}))


if __name__ == "__main__":
    entrypoint(main)
