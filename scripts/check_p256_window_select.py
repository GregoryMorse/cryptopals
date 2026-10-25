"""Check literal lookup, both host routes, all bit positions and signed digits."""

from __future__ import annotations

import json
import random
import subprocess
import sys
from dataclasses import astuple
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, entrypoint
from generate_p256_window_select import extract, render

sys.path.insert(0, str(ROOT))
from Python.Set8 import p256_window_select as host  # noqa: E402
from Python.Set8 import p256_window_table as table_host  # noqa: E402

SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/p256_amd64.go",
    "data/research/go181/LICENSE",
    "data/research/go181/window-select.json",
    "Python/Set8/p256_window_select.py",
    "Python/Set8/p256_window_table.py",
    "CSharp/Set8/P256WindowSelect.cs",
    "scripts/generate_p256_window_select.py",
    "scripts/check_p256_window_select.py",
    "lean/P256SelectProgram.lean",
)

CSHARP = r"""using System.Text.Json;
using Cryptopals.Set8;

using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[0]));
JsonElement root = document.RootElement;
ulong[][] tables = JsonSerializer.Deserialize<ulong[][]>(root.GetProperty("tables"))!;
ulong[] indices = JsonSerializer.Deserialize<ulong[]>(root.GetProperty("indices"))!;
ulong[][] scalars = JsonSerializer.Deserialize<ulong[][]>(root.GetProperty("scalars"))!;
List<ulong[]> selected = [];
foreach (ulong[] table in tables)
foreach (ulong index in indices)
{
    ulong[] manual = P256WindowSelect.SelectWords(table, index);
    if (!manual.SequenceEqual(P256WindowSelect.SelectWords(table, index, false)))
        throw new InvalidOperationException("Lookup route mismatch.");
    selected.Add(manual);
}
List<int[]> windows = [];
List<int[][]> plans = [];
foreach (ulong[] scalar in scalars)
{
    int[] values = new int[256];
    for (int position = 0; position < 256; position++)
    {
        values[position] = P256WindowSelect.ExtractWindow(scalar, position);
        if (values[position] != P256WindowSelect.ExtractWindow(scalar, position, false))
            throw new InvalidOperationException("Window route mismatch.");
    }
    windows.Add(values);
    P256Digit[] manual = P256WindowSelect.Plan(scalar);
    if (!manual.SequenceEqual(P256WindowSelect.Plan(scalar, false)))
        throw new InvalidOperationException("Plan route mismatch.");
    plans.Add(manual.Select(d =>
        new int[] { d.Position, d.Window, d.Magnitude, d.Sign }).ToArray());
}
List<int[]> booths = [];
for (int window = 0; window < 64; window++)
{
    var manual = P256WindowSelect.Booth(window);
    if (manual != P256WindowSelect.Booth(window, false))
        throw new InvalidOperationException("Booth mismatch.");
    booths.Add([manual.Magnitude, manual.Sign]);
}
Action[] invalid = [
    () => P256WindowSelect.SelectWords(new ulong[191], 1),
    () => P256WindowSelect.ExtractWindow(new ulong[3], 0),
    () => P256WindowSelect.ExtractWindow(new ulong[4], -1),
    () => P256WindowSelect.ExtractWindow(new ulong[4], 256),
    () => P256WindowSelect.Booth(-1),
    () => P256WindowSelect.Booth(64),
    () => P256WindowSelect.Plan(new ulong[5])
];
int rejected = 0;
foreach (Action call in invalid)
{
    try { call(); }
    catch (ArgumentException) { rejected++; }
}
if (rejected != invalid.Length)
    throw new InvalidOperationException("Missing input rejection.");
File.WriteAllText(args[1], JsonSerializer.Serialize(
    new { selected, windows, plans, booths }));
Console.WriteLine(JsonSerializer.Serialize(new {
    passed = true, selected = selected.Count, scalars = scalars.Length, rejected }));
"""


def hashes() -> dict[str, str]:
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def run(*arguments: str | Path) -> str:
    result = subprocess.run(
        [str(a) for a in arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf8",
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])
    return result.stdout


def literal(table: list[int], index: int, source: dict) -> tuple[list[int], int]:
    """Independent instruction interpreter with a tested, rather than unrolled, JNE."""
    r, lane_radix, v = 1 << 64, 1 << 32, 1 << 128
    registers = [(v - i - 1) for i in range(16)]
    output, ax, di, count, loads = [r - i - 1 for i in range(16)], r - 1, r - 1, 0, []

    def packed(a: int, b: int, operation: str) -> int:
        total = 0
        for lane in range(4):
            x = a >> (32 * lane) & (lane_radix - 1)
            y = b >> (32 * lane) & (lane_radix - 1)
            value = (
                (x + y) % lane_radix
                if operation == "add"
                else (x - y) % lane_radix
                if operation == "sub"
                else lane_radix - 1
                if x == y
                else 0
            )
            total += value << (32 * lane)
        return total

    def section(name: str) -> None:
        nonlocal ax, di, count
        for item in source["sections"][name]:
            op, *args = item["instruction"][1:].split()
            args = [int(a) for a in args]
            if op == "index":
                ax = index % r
            elif op == "tableBase":
                di = 0
            elif op == "count":
                ax = args[0] % r
            elif op == "low":
                registers[args[0]] = ax % lane_radix
            elif op == "load":
                offset, dest = args
                assert (di + offset) % 8 == 0 and di + offset + 16 <= 1536
                address = (di + offset) // 8
                registers[dest] = table[address] + r * table[address + 1]
                loads.append(address)
            elif op == "store":
                source_register, offset = args
                assert offset % 8 == 0 and offset + 16 <= 96
                output[offset // 8] = registers[source_register] % r
                output[offset // 8 + 1] = registers[source_register] // r
            elif op == "advance":
                di = (di + args[0]) % r
            elif op == "decrement":
                ax = (ax - 1) % r
            elif op in ("outputBase", "jump", "ret"):
                pass
            else:
                source_register, dest = args
                a, b = registers[dest], registers[source_register]
                if op == "move":
                    registers[dest] = b
                elif op == "xor":
                    registers[dest] = a ^ b
                elif op == "and":
                    registers[dest] = a & b
                elif op == "shuffle":
                    registers[dest] = sum(
                        (b % lane_radix) << (32 * lane) for lane in range(4)
                    )
                else:
                    assert op in ("add", "sub", "equal")
                    registers[dest] = packed(a, b, op)
            count += 1
            assert all(0 <= x < v for x in registers)
            assert 0 <= ax < r and 0 <= di < r and all(0 <= x < r for x in output)

    section("header")
    iterations = 0
    while ax:
        assert ax == 16 - iterations and di == 96 * iterations
        section("body")
        iterations += 1
        assert iterations <= 16
    section("footer")
    assert iterations == 16 and di == 1536 and count == 407
    assert loads == list(range(0, 192, 2))
    assert output[12:] == [r - i - 1 for i in range(12, 16)]
    return output[:12], count


def main() -> None:
    before, source = hashes(), extract()
    assert (
        json.loads((ROOT / "data/research/go181/window-select.json").read_text())
        == source
    )
    assert (ROOT / "lean/P256SelectProgram.lean").read_text(encoding="utf8") == render(
        source
    )
    r, limit = 1 << 64, 1 << 256
    rng = random.Random(0xA3C1B)
    tables = [[0] * 192, [r - 1] * 192, list(range(192))]
    tables += [[(1 << (i % 64)) for i in range(192)]]
    tables += [[rng.randrange(r) for _ in range(192)] for _ in range(32)]
    for point in ((0, 0, 0), (1, 2, 3), (limit - 1,) * 3):
        tables.append(table_host.build_words(point))
    indices = sorted(
        set(range(19))
        | {31, 32, 63, 64, (1 << 32) - 1, r - 1}
        | {(1 << 32) + n for n in range(19)}
        | {(1 << 63) + n for n in range(19)}
    )
    scalars = {0, limit - 1}
    for bit in range(256):
        scalars |= {1 << bit, (1 << bit) - 1, limit - (1 << bit)}
    scalars |= {rng.randrange(limit) for _ in range(256)}
    words = [
        [scalar >> (64 * i) & (r - 1) for i in range(4)] for scalar in sorted(scalars)
    ]
    matrix = dict(tables=tables, indices=indices, scalars=words)
    matrix_text = json.dumps(matrix)
    work = ROOT / "outputs/research/mathematics/window-select-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(CSHARP, encoding="utf8")
    project = work / "WindowSelectHost.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<TreatWarningsAsErrors>true</TreatWarningsAsErrors>"
        "<CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>"
        "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>"
        "<UseSharedCompilation>false</UseSharedCompilation>"
        "<NuGetAudit>false</NuGetAudit></PropertyGroup><ItemGroup>"
        '<Compile Include="Program.cs" />'
        f'<Compile Include="{(ROOT / "CSharp/Set8/P256WindowSelect.cs").as_posix()}" />'
        "</ItemGroup></Project>",
        encoding="utf8",
    )
    (work / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    vectors, output = work / "input.json", work / "result.json"
    vectors.write_text(matrix_text, encoding="utf8")
    run(
        "dotnet",
        "restore",
        project,
        "--configfile",
        work / "NuGet.Config",
        "--verbosity",
        "quiet",
    )
    receipt = json.loads(
        run(
            "dotnet",
            "run",
            "--project",
            project,
            "--no-restore",
            "--no-launch-profile",
            "--verbosity",
            "quiet",
            "--",
            vectors,
            output,
        )
        .strip()
        .splitlines()[-1]
    )
    assert receipt == dict(
        passed=True, selected=len(tables) * len(indices), scalars=len(words), rejected=7
    )
    csharp = json.loads(output.read_text())
    lookups, instructions = 0, 0
    for table in tables:
        for index in indices:
            manual = host.select_words(table, index)
            assert manual == host.select_words(table, index, manual=False)
            interpreted, count = literal(table, index, source)
            assert manual == interpreted == csharp["selected"][lookups]
            lookups += 1
            instructions += count
    positions = []
    for number, scalar in enumerate(words):
        value = sum(word << (64 * i) for i, word in enumerate(scalar))
        for position in range(256):
            assert (
                host.extract_window(scalar, position)
                == host.extract_window(scalar, position, manual=False)
                == csharp["windows"][number][position]
                == value >> position & 63
            )
        plan = host.plan(scalar)
        assert plan == host.plan(scalar, manual=False)
        assert [list(astuple(d)) for d in plan] == csharp["plans"][number]
        assert len(plan) == 52 and plan[0].sign == 0
        assert all(0 <= d.magnitude <= 16 and d.sign in (0, 1) for d in plan)
        reconstructed = 0
        for digit in plan:
            reconstructed = 32 * reconstructed + (
                -digit.magnitude if digit.sign else digit.magnitude
            )
        assert reconstructed == value
        positions = [d.position for d in plan]
    for window in range(64):
        assert (
            host.booth(window)
            == host.booth(window, manual=False)
            == tuple(csharp["booths"][window])
        )
    invalid = (
        lambda: host.select_words([0] * 191, 1),
        lambda: host.select_words([0] * 191 + [-1], 1),
        lambda: host.select_words([0] * 191 + [r], 1),
        lambda: host.select_words([0] * 192, -1),
        lambda: host.select_words([0] * 192, r),
        lambda: host.extract_window([0] * 3, 0),
        lambda: host.extract_window([0] * 4, -1),
        lambda: host.extract_window([0] * 4, 256),
        lambda: host.booth(-1),
        lambda: host.booth(64),
        lambda: host.plan([0] * 5),
    )
    for call in invalid:
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("Missing input rejection")
    assert hashes() == before
    report = dict(
        checkedAt=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(matrix_text.encode()).hexdigest(),
        tables=len(tables),
        indices=len(indices),
        completeLookups=lookups,
        literalInstructions=instructions,
        literalInstructionsPerLookup=407,
        scalars=len(words),
        bitPositions=256 * len(words),
        signedPlans=len(words),
        digitsPerPlan=52,
        positions=positions,
        boothInputs=64,
        rejectedPython=len(invalid),
        rejectedCSharp=7,
        routes=[
            "Python manual",
            "Python reference",
            "C# manual",
            "C# reference",
            "literal source interpreter",
        ],
        scope=(
            "Deterministic table/word/digit arithmetic only; "
            "no protocol or probability claim."
        ),
    )
    (ROOT / "docs/benchmarks/p256-window-select-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {lookups} complete lookups, {instructions} literal instructions, "
        f"{len(words)} scalars and {256 * len(words)} bit positions"
    )


if __name__ == "__main__":
    entrypoint(main)
