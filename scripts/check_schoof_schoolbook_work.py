"""Check signed source convolution prefixes and their proved bit-work model."""
# Preserve the isolated C# source and instrumentation as readable statements.
# ruff: noqa: E501

from __future__ import annotations

import itertools
import json
import random
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint

sys.path.insert(0, str(ROOT))
from Python.Set8.division_polynomials import _schoolbook_convolution  # noqa: E402

MODULES = (
    "IntegerCoefficientMass",
    "SchoofSchoolbookBounds",
    "SchoofSchoolbookWork",
    "SchoofCoefficientBitBudget",
)
SOURCES = (
    "scripts/check_schoof_schoolbook_work.py",
    "Python/Set8/division_polynomials.py",
    "CSharp/Set8/Schoof.cs",
    "lean/SchoofIntBridge.lean",
    "lean/SchoofKaratsuba.lean",
) + tuple(f"lean/{module}.lean" for module in MODULES)

PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach (JsonElement row in data.RootElement.EnumerateArray()) {
    BigInteger[] left=row[0].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    BigInteger[] right=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    BigInteger[] actual=NativeSchoolbook.Run(left,right);
    var checkedRun=NativeSchoolbook.Instrument(left,right);
    if (!actual.SequenceEqual(checkedRun.Values)) throw new Exception("Instrumentation changed output");
    results.Add(new {values=actual.Select(x=>x.ToString()).ToArray(),updates=checkedRun.Updates,cost=checkedRun.Cost.ToString()});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""

WRAPPER = r"""
    private static BigInteger CurrentMass, Limit, Work;
    private static int Visits;
    private static BigInteger Charge(BigInteger a,BigInteger b) => BigInteger.Pow(BigInteger.Abs(a).GetBitLength()+BigInteger.Abs(b).GetBitLength()+1,2);
    private static void Update(BigInteger[] values,int index,BigInteger lead,BigInteger coefficient) {
        BigInteger old=values[index],product=lead*coefficient;
        Work+=Charge(lead,coefficient)+Charge(old,product)+5;
        values[index]+=product;
        CurrentMass+=BigInteger.Abs(values[index])-BigInteger.Abs(old);
        if (CurrentMass>Limit || BigInteger.Abs(product)>Limit) throw new Exception("Prefix envelope violated");
        Visits++;
    }
    public static BigInteger[] Run(BigInteger[] left,BigInteger[] right) => SchoolbookConvolution(left,right);
    public static (BigInteger[] Values,int Updates,BigInteger Cost) Instrument(BigInteger[] left,BigInteger[] right) {
        CurrentMass=Work=0; Visits=0;
        Limit=left.Aggregate(BigInteger.Zero,(s,x)=>s+BigInteger.Abs(x))*right.Aggregate(BigInteger.Zero,(s,x)=>s+BigInteger.Abs(x));
        BigInteger[] result=InstrumentedConvolution(left,right);
        if (left.Length>0 && right.Length>0) Work+=4*left.Length+1;
        return (result,Visits,Work);
    }
"""


def command(*args):
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True, encoding="utf8"
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-4000:])


def charge(left, right):
    return (abs(int(left)).bit_length() + abs(int(right)).bit_length() + 1) ** 2


class Trace:
    def __init__(self, left, right):
        self.limit = sum(map(abs, left)) * sum(map(abs, right))
        self.mass = self.work = self.updates = 0

    def update(self, old, product):
        self.work += charge(old, product) + 5
        new = int(old) + int(product)
        self.mass += abs(new) - abs(int(old))
        assert 0 <= self.mass <= self.limit and abs(int(product)) <= self.limit
        self.updates += 1
        return TracedInt(new, self)


class TracedInt(int):
    def __new__(cls, value, trace):
        result = super().__new__(cls, value)
        result.trace = trace
        return result

    def __mul__(self, other):
        self.trace.work += charge(self, other)
        return TracedInt(int(self) * int(other), self.trace)

    def __add__(self, other):
        return self.trace.update(self, other)

    def __radd__(self, other):
        return self.trace.update(other, self)


def reference(left, right):
    """Unskipped reference, independently charging C#'s full row traversal."""
    if not left or not right:
        return (), 0
    values = [0] * (len(left) + len(right) - 1)
    work = 4 * len(left) + 1
    for i, lead in enumerate(left):
        for j, coefficient in enumerate(right):
            product = lead * coefficient
            work += charge(lead, coefficient) + charge(values[i + j], product) + 5
            values[i + j] += product
    return tuple(values), work


def main():
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    small = [
        tuple(values)
        for width in range(4)
        for values in itertools.product((-1, 0, 1), repeat=width)
    ]
    cases = list(itertools.product(small, repeat=2))
    rng = random.Random(0xA6A)
    lengths = (1, 2, 7, 31, 63, 64, 65, 127)
    for left_length, right_length in itertools.product(lengths, repeat=2):
        for bits in (1, 8, 128, 1024):
            left = tuple(
                rng.randrange(-(1 << bits), 1 << bits) for _ in range(left_length)
            )
            right = tuple(
                rng.randrange(-(1 << bits), 1 << bits) for _ in range(right_length)
            )
            cases.append((left, right))
        cases.append(
            (
                (0,) * left_length,
                (1, -1) * (right_length // 2) + (1,) * (right_length % 2),
            )
        )

    expected = []
    python_updates = csharp_updates = 0
    for left, right in cases:
        trace = Trace(left, right)
        traced = _schoolbook_convolution(
            tuple(TracedInt(x, trace) for x in left),
            tuple(TracedInt(x, trace) for x in right),
        )
        actual = tuple(map(int, traced))
        ordinary = _schoolbook_convolution(left, right)
        unskipped, csharp_cost = reference(left, right)
        assert actual == ordinary == unskipped
        assert trace.updates == sum(value != 0 for value in left) * len(right)
        left_mass, right_mass = sum(map(abs, left)), sum(map(abs, right))
        bits = (left_mass + right_mass + left_mass * right_mass + 1).bit_length()
        each = 2 * (2 * bits + 1) ** 2 + 5
        core_budget = len(left) * (len(right) * each + 4) + 1
        python_cost = trace.work + (
            3 * len(left) + sum(value != 0 for value in left) + 1
            if left and right
            else 0
        )
        assert python_cost <= core_budget and csharp_cost <= core_budget
        assert all(abs(value).bit_length() <= bits for value in actual)
        python_updates += trace.updates
        csharp_updates += len(left) * len(right)
        expected.append(
            dict(
                values=list(map(str, actual)),
                updates=len(left) * len(right),
                cost=str(csharp_cost),
            )
        )

    work = ROOT / "outputs/research/mathematics/schoof-schoolbook-host"
    work.mkdir(parents=True, exist_ok=True)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    begin = source.index("    private static BigInteger[] SchoolbookConvolution(")
    end = source.index("    private static BigInteger[] Convolution(", begin)
    method = source[begin:end]
    update = "result[i + j] += left[i] * right[j];"
    assert method.count(update) == 1
    instrumented = method.replace(
        "SchoolbookConvolution(", "InstrumentedConvolution("
    ).replace(update, "Update(result,i+j,left[i],right[j]);")
    (work / "NativeSchoolbook.cs").write_text(
        "using System.Numerics;\ninternal static class NativeSchoolbook {\n"
        + method
        + instrumented
        + WRAPPER
        + "}\n",
        encoding="utf8",
    )
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    project = work / "SchoolbookWork.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    inputs, outputs = work / "input.json", work / "output.json"
    matrix = json.dumps(
        [[list(map(str, left)), list(map(str, right))] for left, right in cases]
    )
    inputs.write_text(matrix, encoding="utf8")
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
    assert json.loads(outputs.read_text()) == expected
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in before.items()
    )
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(matrix.encode()).hexdigest(),
        cases=len(cases),
        pythonUpdates=python_updates,
        csharpUpdates=csharp_updates,
        largestInputLength=max(len(values) for pair in cases for values in pair),
        largestInputCoefficientBits=max(
            abs(value).bit_length()
            for pair in cases
            for values in pair
            for value in values
        ),
        nativeMethodSourceSha256=sha256(method.encode()).hexdigest(),
        scope="Exact raw source method, instrumented source method, independent signed convolution and every-update l1 envelope. Python instrumentation uses integer subclasses through the unchanged production function; C# instrumentation changes only its multiply/add statement into a checked wrapper and is compared to the exact original method. Counts and arithmetic-core charges match their Lean models. Neither allocation/runtime cost nor full Karatsuba/counter complexity is claimed.",
    )
    (ROOT / "docs/benchmarks/schoof-schoolbook-work-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(cases)} signed convolutions; {python_updates} Python and {csharp_updates} C# multiply/add updates; all prefix and bit-work bounds"
    )


if __name__ == "__main__":
    entrypoint(main)
