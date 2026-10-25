"""Check all raw table routes against literal word programs and group arithmetic."""

from __future__ import annotations

import json
import random
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from itertools import product
from pathlib import Path

from _common import ROOT, entrypoint
from check_p256_point_add import affine, affine_add
from check_p256_point_add import raw_trace as add_trace
from check_p256_point_add import safe_gates as add_gates
from check_p256_point_double import raw_trace as double_trace
from check_p256_point_double import safe_gates as double_gates
from check_p256_point_double import word
from generate_p256_window_table import (
    extract,
    render_algebra,
    render_group,
    render_program,
    render_range,
)

sys.path.insert(0, str(ROOT))
from Python.Set8 import p256_window_table as host  # noqa: E402

SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_amd64.go",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/window-table.json",
    "data/research/go181/point-double.json",
    "data/research/go181/point-add.json",
    "data/research/go181/word-programs.json",
    "data/research/go181/point-macros.json",
    "data/research/go181/control-programs.json",
    "data/research/go181/half-program.json",
    "Python/Set8/p256_montgomery.py",
    "Python/Set8/p256_window_table.py",
    "CSharp/Set8/P256WindowTable.cs",
    "scripts/check_p256_window_table.py",
    "scripts/generate_p256_window_table.py",
    "scripts/check_p256_point_add.py",
    "scripts/check_p256_point_double.py",
    "scripts/generate_p256_point_add.py",
    "scripts/generate_p256_add_algebra.py",
    "scripts/generate_p256_add_field.py",
    "scripts/generate_p256_point_double.py",
    "scripts/generate_p256_word_programs.py",
    "scripts/generate_p256_internal_mul_lean.py",
    "lean/P256TableAlgebra.lean",
    "lean/P256TableProgram.lean",
    "lean/P256TableRange.lean",
    "lean/P256TableGroup.lean",
)

CSHARP = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

string[][] inputs = JsonSerializer.Deserialize<string[][]>(File.ReadAllText(args[0]))!;
List<object> results = [];
foreach (string[] values in inputs)
{
    P256RawPoint point = new(BigInteger.Parse(values[0]),
        BigInteger.Parse(values[1]), BigInteger.Parse(values[2]));
    ulong[] manual = P256WindowTable.BuildWords(point);
    ulong[] efficient = P256WindowTable.BuildWords(point, false);
    if (!manual.SequenceEqual(efficient))
        throw new InvalidOperationException("C# raw array mismatch.");
    P256RawPoint[] table = P256WindowTable.Build(point);
    string[][] points = new string[16][];
    for (int slot = 0; slot < 16; slot++)
    {
        P256RawPoint p = P256WindowTable.ReadPoint(manual, slot);
        if (p != table[slot])
            throw new InvalidOperationException("C# indexed table mismatch.");
        points[slot] = [p.X.ToString(), p.Y.ToString(), p.Z.ToString()];
    }
    results.Add(new { points, words = manual.Select(x => x.ToString()).ToArray() });
}
int rejected = 0;
void Reject(Action action)
{
    try { action(); }
    catch (ArgumentOutOfRangeException) { rejected++; return; }
    throw new InvalidOperationException("Invalid raw input accepted.");
}
foreach (bool manual in new[] { true, false })
{
    Reject(() => P256WindowTable.Build(new(-1, 0, 0), manual));
    Reject(() => P256WindowTable.Build(new(0, P256WindowTable.Modulus, 0), manual));
}
Reject(() => P256WindowTable.StorePoint(new ulong[192], 16, new(0, 0, 0)));
Reject(() => P256WindowTable.StorePoint(new ulong[191], 0, new(0, 0, 0)));
Reject(() => P256WindowTable.ReadPoint(new ulong[192], -1));
File.WriteAllText(args[1], JsonSerializer.Serialize(results));
Console.WriteLine(JsonSerializer.Serialize(new
    { passed = true, cases = inputs.Length, rejected }));
"""


def hashes():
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


def main() -> None:
    before, data = hashes(), extract()
    assert (
        json.loads((ROOT / "data/research/go181/window-table.json").read_text()) == data
    )
    for module, expected in (
        ("P256TableAlgebra", render_algebra()),
        ("P256TableProgram", render_program(data)),
        ("P256TableRange", render_range()),
        ("P256TableGroup", render_group()),
    ):
        assert (ROOT / f"lean/{module}.lean").read_text(encoding="utf8") == expected
    p, r, gap = host.PRIME, host.MODULUS, host.GAP
    programs = (
        word.programs()
        | json.loads((ROOT / "data/research/go181/point-macros.json").read_text())[
            "programs"
        ]
    )
    programs["half"] = json.loads(
        (ROOT / "data/research/go181/half-program.json").read_text()
    )["program"]
    programs["subtract"] = json.loads(
        (ROOT / "data/research/go181/control-programs.json").read_text()
    )["programs"]["subtraction"]
    names = dict(
        multiply="p256MulInternal",
        square="p256SqrInternal",
        add="p256AddInline",
        double="p256MulBy2Inline",
        subtract="subtract",
        half="half",
    )
    point_programs = {
        kind: json.loads((ROOT / f"data/research/go181/point-{kind}.json").read_text())
        for kind in ("double", "add")
    }
    edges = (0, 1, gap - 1, gap, p - 1, p, p + 1, r - 1)
    rng = random.Random(0xA3C1A)
    matrix = set(product(edges, repeat=3))
    matrix |= {tuple(rng.randrange(r) for _ in range(3)) for _ in range(64)}
    matrix |= {tuple(rng.randrange(p) for _ in range(3)) for _ in range(64)}
    matrix |= {tuple(n * r % p for n in point) for point in product(range(4), repeat=3)}
    generator = (
        int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16),
        int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16),
    )
    for scale in (1, 2, 3, 17):
        matrix.add(
            (
                generator[0] * scale**2 * r % p,
                generator[1] * scale**3 * r % p,
                scale * r % p,
            )
        )
    matrix = sorted(matrix)
    work = ROOT / "outputs/research/mathematics/window-table-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(CSHARP, encoding="utf8")
    project = work / "WindowTableHost.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<TreatWarningsAsErrors>true</TreatWarningsAsErrors>"
        "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>"
        "<UseSharedCompilation>false</UseSharedCompilation><NuGetAudit>false</NuGetAudit>"
        '</PropertyGroup><ItemGroup><Compile Include="Program.cs" />'
        f'<Compile Include="{(ROOT / "CSharp/Set8/P256WindowTable.cs").as_posix()}" />'
        "</ItemGroup></Project>",
        encoding="utf8",
    )
    (work / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    vectors, output = work / "input.json", work / "result.json"
    vectors.write_text(
        json.dumps([[str(v) for v in point] for point in matrix]), encoding="utf8"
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
    csharp = json.loads(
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
    assert csharp == dict(passed=True, cases=len(matrix), rejected=7)
    host_tables = json.loads(output.read_text())
    counts, failed_ranges = Counter(), Counter()
    inverse = pow(r, -1, p)
    rejected = 0
    invalid = []
    for route in (True, False):
        invalid.extend(
            (
                lambda route=route: host.build((-1, 0, 0), manual=route),
                lambda route=route: host.build((0, r, 0), manual=route),
            )
        )
    invalid.extend(
        (
            lambda: host.store_point([0] * 192, 16, (0, 0, 0)),
            lambda: host.store_point([0] * 191, 0, (0, 0, 0)),
            lambda: host.read_point([0] * 192, -1),
        )
    )
    for operation in invalid:
        try:
            operation()
        except ValueError:
            rejected += 1
        else:
            raise AssertionError("Python accepted an invalid raw input")
    assert rejected == csharp["rejected"] == 7

    def point_call(kind, left, right=None):
        frame = dict(enumerate((*left, *(right or ()))))
        banks, result = {}, {}
        program = point_programs[kind]
        for step in program["steps"]:
            op = step["kind"]
            if op == "load":
                banks[step["bank"]] = frame[step["slot"]]
            elif op == "store":
                frame[step["slot"]] = banks[step["bank"]]
            elif op == "copy":
                banks[step["destination"]] = banks[step["bank"]]
            elif op == "output":
                result[step["slot"]] = banks[step["bank"]]
            else:
                call = step["call"]
                evaluated = word.execute_program(
                    programs[names[call]], banks["left"], banks.get("right", 0)
                )
                assert evaluated.instructions == step["arithmeticInstructions"]
                assert all(0 <= n < word.RADIX for _, n in evaluated.registers)
                banks = {
                    "right" if call in ("add", "double") else "left": evaluated.result
                }
            assert all(
                0 <= v < r for group in (frame, banks, result) for v in group.values()
            )
        if kind == "double":
            expected = double_trace(*left)
            gates = double_gates(left[0], left[1], expected)
            actual = tuple(result[i] for i in range(3))
        else:
            expected = add_trace(left, right)
            gates = add_gates(expected)
            vectors, output_words = {}, {i: r - 1 for i in range(3)}
            mask = (1 << 128) - 1
            for step in program["vectorSteps"]:
                half, slot, register = step["half"], step["slot"], step["register"]
                if step["kind"] == "load":
                    vectors[register] = frame[slot] >> (128 * half) & mask
                else:
                    shifted_mask = mask << (128 * half)
                    output_words[slot] = (output_words[slot] & ~shifted_mask) | (
                        vectors[register] << (128 * half)
                    )
                assert all(0 <= v <= mask for v in vectors.values())
                assert all(0 <= v < r for v in output_words.values())
            actual = tuple(output_words[i] for i in range(3))
            assert actual == tuple(frame[i] for i in (6, 7, 8))
        assert actual == (expected["xout"], expected["yout"], expected["zout"])
        failed_ranges.update(
            f"{kind}.{gate}" for gate, passed in gates.items() if not passed
        )
        return actual, all(gates.values())

    for case, point in enumerate(matrix):
        manual_words = host.build_words(point)
        assert manual_words == host.build_words(point, manual=False)
        manual = host.build(point)
        assert manual == host.build(point, manual=False)
        native = host_tables[case]
        assert manual_words == list(map(int, native["words"]))
        assert manual == tuple(tuple(map(int, entry)) for entry in native["points"])
        registers, table, all_safe = {0: point}, {}, True
        for step in data["steps"]:
            kind = step["kind"]
            if kind == "store":
                table[step["slot"]] = registers[step["register"]]
            else:
                left = registers[step["left"]]
                right = registers[step["right"]] if kind == "add" else None
                result, safe = point_call(kind, left, right)
                expected = (
                    host.double(left) if kind == "double" else host.add(left, right)
                )
                assert result == expected
                registers[step["destination"]] = result
                all_safe &= safe
            counts["sourceSteps"] += 1
        assert tuple(table[i] for i in range(16)) == manual
        counts["safeTables" if all_safe else "unsafeRawTables"] += 1
        if all_safe:
            start = affine(tuple(v * inverse % p for v in point))
            reference, multiples = None, []
            for _ in range(16):
                reference = affine_add(reference, start)
                multiples.append(reference)
            good_order = start is None or all(v is not None for v in multiples[:14])
            actual = [affine(tuple(v * inverse % p for v in entry)) for entry in manual]
            curve_b = (
                None
                if start is None
                else (start[1] ** 2 - start[0] ** 3 + 3 * start[0]) % p
            )
            if curve_b is not None and (curve_b * curve_b - 4) % p == 0:
                counts["singularCurveControls"] += 1
            elif good_order:
                assert actual == multiples
                counts["groupTables"] += 1
                counts["identityTables"] += start is None
            elif actual != multiples:
                counts["smallOrderFailureControls"] += 1
        # Every single store preserves both neighboring rows and all other words.
        memory = [word.MASK] * 192
        for slot, entry in enumerate(manual):
            old = memory.copy()
            host.store_point(memory, slot, entry)
            assert host.read_point(memory, slot) == entry
            assert (
                memory[: 12 * slot] == old[: 12 * slot]
                and memory[12 * (slot + 1) :] == old[12 * (slot + 1) :]
            )
    assert (
        counts["groupTables"]
        and counts["identityTables"]
        and counts["smallOrderFailureControls"]
    )
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        cases=len(matrix),
        **counts,
        csharp=csharp,
        pythonRejected=rejected,
        routes=4,
        pointCallsPerCase=15,
        doublesPerCase=8,
        additionsPerCase=7,
        tableWords=192,
        expandedPointInstructionsPerCase=30147,
        inputMatrixSha256=sha256(vectors.read_bytes()).hexdigest(),
        failedRangeGates=dict(failed_ranges),
        scope="Pure deterministic raw table, word-copy and curve-group mathematics.",
    )
    (ROOT / "docs/benchmarks/p256-window-table-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(matrix)} complete tables, four Python/C# routes, "
        f"{counts['groupTables']} group cases"
    )


if __name__ == "__main__":
    entrypoint(main)
