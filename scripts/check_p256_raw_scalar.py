"""Cross-check all scalar intermediates and both literal standalone controls."""

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, entrypoint
from check_p256_window_select import SOURCES as SELECT_SOURCES
from check_p256_window_select import literal as literal_select
from check_p256_window_table import SOURCES as TABLE_SOURCES
from generate_p256_scalar_controls import extract as extract_controls
from generate_p256_scalar_controls import render as render_controls
from generate_p256_scalar_schedule import extract as extract_schedule
from generate_p256_scalar_schedule import render as render_schedule
from generate_p256_window_select import extract as extract_select

sys.path.insert(0, str(ROOT))
from Python.Set8 import p256_raw_scalar as host  # noqa: E402

SOURCES = tuple(
    sorted(
        set(
            TABLE_SOURCES
            + SELECT_SOURCES
            + (
                "Python/Set8/p256_raw_scalar.py",
                "CSharp/Set8/P256RawScalar.cs",
                "scripts/generate_p256_scalar_controls.py",
                "scripts/generate_p256_scalar_schedule.py",
                "scripts/check_p256_raw_scalar.py",
                "data/research/go181/scalar-controls.json",
                "data/research/go181/scalar-schedule.json",
                "lean/P256StandaloneNegProgram.lean",
                "lean/P256MoveProgram.lean",
                "lean/P256ScalarProgram.lean",
                "scripts/generate_p256_internal_mul_lean.py",
                "scripts/generate_p256_word_programs.py",
            )
        )
    )
)

CSHARP = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

using JsonDocument document = JsonDocument.Parse(File.ReadAllText(args[0]));
JsonElement root = document.RootElement;
string[][] controls = JsonSerializer.Deserialize<string[][]>(
    root.GetProperty("controls"))!;
string[][] cases = JsonSerializer.Deserialize<string[][]>(root.GetProperty("cases"))!;
static P256RawPoint Read(string[] row, int offset) => new(
    BigInteger.Parse(row[offset]), BigInteger.Parse(row[offset + 1]),
    BigInteger.Parse(row[offset + 2]));
static string[] Point(P256RawPoint p) =>
    [p.X.ToString(), p.Y.ToString(), p.Z.ToString()];
static object Trace(P256ScalarRun run) => new {
    table = run.Table, initial = Point(run.Initial),
    initial_magnitude = run.InitialMagnitude,
    steps = run.Steps.Select(s => new { position = s.Position, window = s.Window,
        magnitude = s.Magnitude, sign = s.Sign, zero_before = s.ZeroBefore,
        zero_after = s.ZeroAfter, values = s.Values.Select(Point).ToArray() }).ToArray()
};
List<object> controlResults = [];
foreach (string[] row in controls)
{
    P256RawPoint a = Read(row, 0), b = Read(row, 3);
    ulong sign = ulong.Parse(row[6]), condition = ulong.Parse(row[7]);
    P256RawPoint negated = P256RawScalar.Negate(a, sign);
    P256RawPoint moved = P256RawScalar.Move(a, b, condition);
    if (negated != P256RawScalar.Negate(a, sign, false) ||
        moved != P256RawScalar.Move(a, b, condition, false))
        throw new InvalidOperationException("Control route mismatch.");
    controlResults.Add(new { negated = Point(negated), moved = Point(moved) });
}
List<object> runs = [];
foreach (string[] row in cases)
{
    P256RawPoint input = Read(row, 0);
    BigInteger scalar = BigInteger.Parse(row[3]);
    P256ScalarRun manual = P256RawScalar.Calculate(input, scalar);
    object result = Trace(manual);
    string reference = JsonSerializer.Serialize(Trace(
        P256RawScalar.Calculate(input, scalar, false)));
    if (JsonSerializer.Serialize(result) != reference)
        throw new InvalidOperationException("Complete scalar route mismatch.");
    runs.Add(result);
}
BigInteger m = P256WindowTable.Modulus;
Action[] invalid = [
    () => P256RawScalar.Calculate(new(-1, 0, 0), 1),
    () => P256RawScalar.Calculate(new(0, m, 0), 1),
    () => P256RawScalar.Calculate(new(0, 0, 0), -1),
    () => P256RawScalar.Calculate(new(0, 0, 0), m),
    () => P256RawScalar.Negate(new(0, 0, m), 1),
    () => P256RawScalar.Move(new(-1, 0, 0), new(0, 0, 0), 1),
    () => P256RawScalar.Move(new(0, 0, 0), new(0, 0, m), 1)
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
    new { controls = controlResults, runs }));
Console.WriteLine(JsonSerializer.Serialize(new {
    passed = true, controls = controls.Length, cases = cases.Length, rejected }));
"""


def hashes() -> dict[str, str]:
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def command(*arguments: str | Path) -> str:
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


def point(words: list[int]) -> tuple[int, int, int]:
    return tuple(sum(words[4 * c + i] << (64 * i) for i in range(4)) for c in range(3))


def literal_negate(
    value: tuple[int, int, int], sign: int, source: dict
) -> tuple[int, int, int]:
    """Interpret original register operands, carry, latched TEST and stores."""
    radix, mask = 1 << 64, (1 << 64) - 1
    aliases = dict(
        re.findall(
            r"^#define (\w+) (\w+)$",
            (ROOT / "data/research/go181/p256_asm_amd64.s")
            .read_text()
            .split("DATA ", 1)[0],
            re.M,
        )
    )
    registers = {
        name: mask - i
        for i, name in enumerate(
            (
                "AX",
                "DX",
                "BX",
                "CX",
                "R8",
                "R9",
                "R10",
                "R11",
                "R12",
                "R13",
                "R14",
                "R15",
                "DI",
                "SI",
                "BP",
            )
        )
    }
    memory = [value[1] >> (64 * i) & mask for i in range(4)] + [mask - 17, mask - 18]
    carry, zero = 1, True

    def reg(name: str) -> str:
        return aliases.get(name, name)

    def read(name: str) -> int:
        if name == "$-1":
            return mask
        if name == "$0":
            return 0
        if name == "p256const0<>(SB)":
            return (1 << 32) - 1
        if name == "p256const1<>(SB)":
            return radix - (1 << 32) + 1
        return registers[reg(name)]

    for item in source["programs"]["p256NegCond"]:
        text = item["sourceText"]
        if text != "RET":
            op, args = text.split(maxsplit=1)
            a, b = [s.strip() for s in args.split(",")]
            if a == "val+0(FP)":
                pass
            elif a == "cond+24(FP)":
                registers[reg(b)] = sign
            elif match := re.fullmatch(r"\(8\*(\d+)\)\(res_ptr\)", a):
                registers[reg(b)] = memory[int(match[1])]
            elif match := re.fullmatch(r"\(8\*(\d+)\)\(res_ptr\)", b):
                memory[int(match[1])] = read(a)
            elif op == "MOVQ":
                registers[reg(b)] = read(a)
            elif op in ("SUBQ", "SBBQ"):
                difference = read(b) - read(a) - (carry if op == "SBBQ" else 0)
                registers[reg(b)], carry = difference & mask, int(difference < 0)
                zero = registers[reg(b)] == 0
            elif op == "TESTQ":
                carry, zero = 0, read(a) & read(b) == 0
            else:
                assert op == "CMOVQEQ"
                if zero:
                    registers[reg(b)] = read(a)
        assert all(0 <= n < radix for n in registers.values())
        assert all(0 <= n < radix for n in memory) and carry in (0, 1)
    assert memory[4:] == [mask - 17, mask - 18]
    return value[0], sum(n << (64 * i) for i, n in enumerate(memory[:4])), value[2]


def literal_move(
    left: tuple[int, int, int],
    right: tuple[int, int, int],
    condition: int,
    source: dict,
) -> tuple[int, int, int]:
    """Interpret all 44 source instructions with independent snapshot arrays."""
    radix, lane, mask = 1 << 64, 1 << 32, (1 << 128) - 1
    a = [n >> (64 * i) & (radix - 1) for n in left for i in range(4)]
    b = [n >> (64 * i) & (radix - 1) for n in right for i in range(4)]
    output, vectors = [radix - 7] * 14, [mask - i for i in range(16)]

    def pair(words: list[int], offset: int) -> int:
        return words[offset] + radix * words[offset + 1]

    for item in source["programs"]["p256MovCond"]:
        text = item["sourceText"]
        if text != "RET":
            op, arguments = text.split(maxsplit=1)
            args = [s.strip() for s in arguments.split(",")]
            if args[0] in ("res+0(FP)", "a+24(FP)", "b+48(FP)"):
                pass
            elif args[0] == "cond+72(FP)":
                vectors[12] = condition
            elif op == "PSHUFD":
                vectors[12] = sum((vectors[12] % lane) << (32 * i) for i in range(4))
            elif match := re.fullmatch(r"\(16\*(\d+)\)\(x_ptr\)", args[0]):
                dest = int(args[1][1:])
                vectors[dest] = (vectors[dest] ^ mask) & pair(a, 2 * int(match[1]))
            elif match := re.fullmatch(r"\(16\*(\d+)\)\(y_ptr\)", args[0]):
                vectors[int(args[1][1:])] = pair(b, 2 * int(match[1]))
            elif match := re.fullmatch(r"\(16\*(\d+)\)\(res_ptr\)", args[1]):
                offset, value = 2 * int(match[1]), vectors[int(args[0][1:])]
                output[offset : offset + 2] = [value % radix, value // radix]
            else:
                src, dst = int(args[0][1:]), int(args[1][1:])
                x, y = vectors[dst], vectors[src]
                if op == "MOVOU":
                    vectors[dst] = y
                elif op == "PXOR":
                    vectors[dst] = x ^ y
                elif op == "PAND":
                    vectors[dst] = x & y
                else:
                    assert op == "PCMPEQL"
                    vectors[dst] = sum(
                        (
                            (lane - 1)
                            if (x >> (32 * i)) % lane == (y >> (32 * i)) % lane
                            else 0
                        )
                        << (32 * i)
                        for i in range(4)
                    )
        assert all(0 <= n <= mask for n in vectors)
        assert all(0 <= n < radix for n in output)
    assert output[12:] == [radix - 7] * 2
    return point(output[:12])


def serialized(run: host.Run) -> dict:
    result = asdict(run)
    result["table"] = list(run.table)
    result["initial"] = [str(n) for n in run.initial]
    for item in result["steps"]:
        item["values"] = [[str(n) for n in value] for value in item["values"]]
    result["steps"] = list(result["steps"])
    return result


def interpret(
    input_point: tuple[int, int, int],
    scalar: int,
    controls: dict,
    schedule: dict,
    select_source: dict,
) -> dict:
    """Execute the extracted caller with separately checked raw point callees."""
    table = host.points.build_words(input_point, manual=False)
    registers, steps = {}, []

    def digit(window: int) -> tuple[int, int]:
        return ((window + 1) // 2, 0) if window < 32 else ((64 - window) // 2, 1)

    def calls(section: str, magnitude: int, sign: int, zero: int) -> list:
        values = []
        for item in schedule["sections"][section]:
            op, *args = item["instruction"][1:].split()
            dest = int(args[0])
            if op == "double":
                registers[dest] = host.points.double(
                    registers[int(args[1])], manual=False
                )
            elif op == "select":
                registers[dest] = point(
                    literal_select(table, magnitude, select_source)[0]
                )
            elif op == "negate":
                registers[dest] = literal_negate(registers[dest], sign, controls)
            elif op == "add":
                registers[dest] = host.points.add(
                    registers[int(args[1])], registers[int(args[2])], manual=False
                )
            else:
                assert op == "move"
                condition = magnitude if args[3] == ".magnitude" else zero
                registers[dest] = literal_move(
                    registers[int(args[1])],
                    registers[int(args[2])],
                    condition,
                    controls,
                )
            values.append(registers[dest])
        return values

    magnitude, _ = digit(scalar >> 254 & 63)
    calls("initial", magnitude, 0, 0)
    initial, zero = registers[0], magnitude
    for position in list(range(249, 3, -5)) + [-1]:
        window = scalar >> position & 63 if position >= 0 else 2 * scalar & 63
        mag, sign = digit(window)
        values = calls("body" if position >= 0 else "final", mag, sign, zero)
        after = zero | mag if position >= 0 else zero
        assert len(values) == 10 and 0 <= after <= 31
        steps.append(host.Step(position, window, mag, sign, zero, after, tuple(values)))
        zero = after
    return serialized(host.Run(tuple(table), initial, magnitude, tuple(steps)))


def main() -> None:
    before, controls, schedule, select_source = (
        hashes(),
        extract_controls(),
        extract_schedule(),
        extract_select(),
    )
    for name, data in (("scalar-controls", controls), ("scalar-schedule", schedule)):
        assert (
            json.loads((ROOT / f"data/research/go181/{name}.json").read_text()) == data
        )
    for name, expected in (
        ("P256StandaloneNegProgram", render_controls(controls, True)),
        ("P256MoveProgram", render_controls(controls, False)),
        ("P256ScalarProgram", render_schedule(schedule)),
    ):
        assert (ROOT / f"lean/{name}.lean").read_text(encoding="utf8") == expected
    rng, m, p = random.Random(0xA3C2A), host.MODULUS, host.PRIME
    raw_points = [
        (rng.randrange(m), n, rng.randrange(m))
        for n in (0, 1, p - 1, p, p + 1, p + 2, m - 2, m - 1)
    ]
    raw_points += [tuple(rng.randrange(m) for _ in range(3)) for _ in range(128)]
    raw_points += [
        (rng.randrange(m), p + rng.randrange(1, m - p), rng.randrange(m))
        for _ in range(32)
    ]
    flags = (0, 1, 2, 16, 31, 1 << 32, (1 << 32) + 1, (1 << 64) - 1)
    control_matrix = [
        list(a + b) + [sign, condition]
        for i, a in enumerate(raw_points)
        for sign, condition in zip(flags, flags[::-1], strict=True)
        for b in [raw_points[(i + 17) % len(raw_points)]]
    ]
    edges = (
        0,
        1,
        2,
        15,
        16,
        31,
        32,
        63,
        64,
        (1 << 64) - 1,
        1 << 64,
        1 << 128,
        1 << 192,
        1 << 254,
        m - 2,
        m - 1,
    )
    gx = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
    gy = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
    bases = [
        (0, 0, 0),
        (m * gx % p, m * gy % p, m % p),
        (1, 2, 3),
        (m - 1,) * 3,
        (1, p + 1, 1),
        (p, p, p),
    ]
    cases = sorted(
        {a + (scalar,) for a in bases for scalar in edges}
        | {tuple(rng.randrange(m) for _ in range(4)) for _ in range(32)}
    )
    matrix = dict(
        controls=[[str(n) for n in row] for row in control_matrix],
        cases=[[str(n) for n in row] for row in cases],
    )
    matrix_text = json.dumps(matrix)
    work = ROOT / "outputs/research/mathematics/raw-scalar-host"
    work.mkdir(parents=True, exist_ok=True)
    (work / "Program.cs").write_text(CSHARP, encoding="utf8")
    project = work / "RawScalarHost.csproj"
    includes = "".join(
        f'<Compile Include="{(ROOT / f"CSharp/Set8/{name}.cs").as_posix()}" />'
        for name in ("P256WindowTable", "P256WindowSelect", "P256RawScalar")
    )
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>"
        "<TreatWarningsAsErrors>true</TreatWarningsAsErrors>"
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
    inputs, output = work / "input.json", work / "result.json"
    inputs.write_text(matrix_text, encoding="utf8")
    command(
        "dotnet",
        "restore",
        project,
        "--configfile",
        work / "NuGet.Config",
        "--verbosity",
        "quiet",
    )
    receipt = json.loads(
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
            output,
        )
        .strip()
        .splitlines()[-1]
    )
    assert receipt == dict(
        passed=True, controls=len(control_matrix), cases=len(cases), rejected=7
    )
    csharp = json.loads(output.read_text())
    unsafe_controls = 0
    for number, row in enumerate(control_matrix):
        a, b, sign, condition = tuple(row[:3]), tuple(row[3:6]), row[6], row[7]
        negated, moved = host.negate(a, sign), host.move(a, b, condition)
        assert (
            negated
            == host.negate(a, sign, manual=False)
            == literal_negate(a, sign, controls)
        )
        assert (
            moved
            == host.move(a, b, condition, manual=False)
            == literal_move(a, b, condition, controls)
        )
        assert [str(n) for n in negated] == csharp["controls"][number]["negated"]
        assert [str(n) for n in moved] == csharp["controls"][number]["moved"]
        safe = sign == 0 or a[1] <= p
        assert ((negated[1] - (a[1] if sign == 0 else -a[1])) % p == 0) == safe
        unsafe_controls += int(not safe)
    for number, row in enumerate(cases):
        a, scalar = tuple(row[:3]), row[3]
        manual, reference = (
            host.calculate(a, scalar),
            host.calculate(a, scalar, manual=False),
        )
        assert manual == reference and len(manual.steps) == 51
        expected = serialized(manual)
        assert (
            expected
            == csharp["runs"][number]
            == interpret(a, scalar, controls, schedule, select_source)
        )
        assert [s.position for s in manual.steps] == list(range(249, 3, -5)) + [-1]
        assert manual.steps[-1].zero_after == manual.steps[-1].zero_before
        assert all(
            len(s.values) == 10 and all(0 <= n < m for v in s.values for n in v)
            for s in manual.steps
        )
        if scalar == 0:
            assert manual.point == (0, 0, 0)
    invalid = (
        lambda: host.calculate((-1, 0, 0), 1),
        lambda: host.calculate((0, m, 0), 1),
        lambda: host.calculate((0, 0, 0), -1),
        lambda: host.calculate((0, 0, 0), m),
        lambda: host.negate((0, 0, m), 1),
        lambda: host.negate((0, 0, 0), -1),
        lambda: host.negate((0, 0, 0), 1 << 64),
        lambda: host.move((0, 0, 0), (0, 0, 0), -1),
        lambda: host.move((0, 0, 0), (0, 0, 0), 1 << 64),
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
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(matrix_text.encode()).hexdigest(),
        controlCases=len(control_matrix),
        unsafeNegationControls=unsafe_controls,
        standaloneControlInstructions=68 * len(control_matrix),
        completeScalars=len(cases),
        pointSteps=51 * len(cases),
        pointIntermediates=510 * len(cases),
        callerPointInstructions=511 * len(cases),
        literalLookupAndControlInstructions=26876 * len(cases),
        sourcePointControlBudget=557180,
        callerTableWordCopies=192,
        pythonRejected=len(invalid),
        csharpRejected=7,
        routes=[
            "Python manual",
            "Python reference",
            "C# manual",
            "C# reference",
            "extracted caller/control interpreter",
        ],
        scope=(
            "Complete bounded raw arithmetic, every retained caller point and "
            "literal controls; group validity/protocol/probability remain "
            "outside this check."
        ),
    )
    (ROOT / "docs/benchmarks/p256-raw-scalar-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(cases)} complete scalars, {510 * len(cases)} retained points "
        f"and {len(control_matrix)} controls ({unsafe_controls} unsafe negations)"
    )


if __name__ == "__main__":
    entrypoint(main)
