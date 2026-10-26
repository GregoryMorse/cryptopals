"""Exact source instrumentation for recursive signed Karatsuba arithmetic."""
# Preserve readable C# source statements in the isolated harness.
# ruff: noqa: E501

from __future__ import annotations

import ast
import inspect
import itertools
import json
import random
import re
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint

sys.path.insert(0, str(ROOT))
from Python.Set8.division_polynomials import (  # noqa: E402
    _convolution,
    _schoolbook_convolution,
)

MODULES = (
    "SchoofKaratsubaShape",
    "SchoofSignedArrayWrites",
    "SchoofKaratsubaSource",
    "SchoofKaratsubaEnvelope",
    "SchoofSignedArrayWork",
    "SchoofKaratsubaNodeWork",
    "SchoofKaratsubaRecurrence",
    "SchoofKaratsubaRecursiveWork",
    "SchoofKaratsubaReachable",
    "SchoofKaratsubaBitBudget",
)
SOURCES = (
    "scripts/check_schoof_karatsuba_work.py",
    "Python/Set8/division_polynomials.py",
    "CSharp/Set8/Schoof.cs",
    "lean/IntegerCoefficientMass.lean",
    "lean/SchoofSchoolbookBounds.lean",
    "lean/SchoofSchoolbookWork.lean",
    "lean/SchoofCoefficientBitBudget.lean",
) + tuple(f"lean/{module}.lean" for module in MODULES)

PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach (JsonElement row in data.RootElement.EnumerateArray()) {
    BigInteger[] left=row[0].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    BigInteger[] right=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    BigInteger[] actual=NativeKaratsuba.Run(left,right);
    var checkedRun=NativeKaratsuba.Instrument(left,right);
    if (!actual.SequenceEqual(checkedRun.Values)) throw new Exception("Instrumentation changed output");
    results.Add(new {values=actual.Select(x=>x.ToString()).ToArray(),cost=checkedRun.Cost.ToString(),nodes=checkedRun.Nodes,updates=checkedRun.Updates});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""

WRAPPER = r"""
    private static BigInteger Work,Limit;
    private static int Nodes,Updates;
    private static readonly Dictionary<BigInteger[],BigInteger> Masses=[];
    private static BigInteger Mass(BigInteger[] values) => values.Aggregate(BigInteger.Zero,(s,x)=>s+BigInteger.Abs(x));
    private static BigInteger Charge(BigInteger a,BigInteger b) => BigInteger.Pow(BigInteger.Abs(a).GetBitLength()+BigInteger.Abs(b).GetBitLength()+1,2);
    private static void Enter(BigInteger[] left,BigInteger[] right) {
        Nodes++;
        if (Mass(left)>=Limit || Mass(right)>=Limit) throw new Exception("Recursive input bound");
        if (left.Length==0 || right.Length==0) Work++;
        else if (Math.Min(left.Length,right.Length)>=64 && Math.Max(left.Length,right.Length)<=2*Math.Min(left.Length,right.Length)) Work+=39;
    }
    private static void EnterSchoolbook(BigInteger[] left,BigInteger[] right) {
        if (left.Length>0 && right.Length>0) Work+=4*left.Length+1;
    }
    private static void Store(BigInteger[] values,int index,BigInteger value) {
        if (!Masses.TryGetValue(values,out BigInteger oldMass)) oldMass=Mass(values);
        BigInteger updated=oldMass-BigInteger.Abs(values[index])+BigInteger.Abs(value);
        if (updated>=Limit || BigInteger.Abs(value)>=Limit) throw new Exception("Every-prefix bound");
        values[index]=value; Masses[values]=updated; Updates++;
    }
    private static void Product(BigInteger[] values,int index,BigInteger a,BigInteger b) {
        BigInteger product=a*b;
        if (BigInteger.Abs(product)>=Limit) throw new Exception("Raw product bound");
        Work+=Charge(a,b)+Charge(values[index],product)+5;
        Store(values,index,values[index]+product);
    }
    private static void Write(BigInteger[] values,int index,BigInteger coefficient,int sign) {
        Work+=Charge(sign,coefficient)+Charge(values[index],sign*coefficient)+5;
        Store(values,index,values[index]+sign*coefficient);
    }
    private static void PutSum(BigInteger[] values,int index,BigInteger a,BigInteger b) {
        Work+=Charge(a,b)+5; Store(values,index,a+b);
    }
    public static BigInteger[] Run(BigInteger[] left,BigInteger[] right) => Convolution(left,right);
    public static (BigInteger[] Values,BigInteger Cost,int Nodes,int Updates) Instrument(BigInteger[] left,BigInteger[] right) {
        int depth=(int)new BigInteger(Math.Max(left.Length,right.Length)).GetBitLength();
        Limit=BigInteger.Pow(5,depth+1)*(Mass(left)+1)*(Mass(right)+1);
        Work=0; Nodes=Updates=0; Masses.Clear();
        BigInteger[] result=InstrumentedConvolution(left,right);
        return (result,Work,Nodes,Updates);
    }
"""


def charge(left, right):
    return (abs(left).bit_length() + abs(right).bit_length() + 1) ** 2


class Tracker:
    def __init__(self, left, right):
        depth = max(len(left), len(right)).bit_length()
        self.limit = (
            5 ** (depth + 1) * (sum(map(abs, left)) + 1) * (sum(map(abs, right)) + 1)
        )
        self.cost = self.nodes = self.updates = self.sum_mass = 0
        self.masses = {}
        self.arrays = []  # Retain identity keys throughout this instrumented run.

    def enter(self, left, right):
        self.nodes += 1
        assert sum(map(abs, left)) < self.limit and sum(map(abs, right)) < self.limit
        if not left or not right:
            self.cost += 1
        elif min(len(left), len(right)) >= 64 and max(len(left), len(right)) <= 2 * min(
            len(left), len(right)
        ):
            self.cost += 39

    def schoolbook_enter(self, left, right):
        if left and right:
            self.cost += 3 * len(left) + sum(value != 0 for value in left) + 1

    def store(self, values, index, value):
        key = id(values)
        if key not in self.masses:
            self.masses[key] = sum(map(abs, values))
            self.arrays.append(values)
        self.masses[key] += abs(value) - abs(values[index])
        assert 0 <= self.masses[key] < self.limit and abs(value) < self.limit
        values[index] = value
        self.updates += 1

    def product(self, values, index, left, right):
        product = left * right
        assert abs(product) < self.limit
        self.cost += charge(left, right) + charge(values[index], product) + 5
        self.store(values, index, values[index] + product)

    def write(self, values, index, coefficient, sign):
        self.cost += (
            charge(sign, coefficient) + charge(values[index], sign * coefficient) + 5
        )
        self.store(values, index, values[index] + sign * coefficient)

    def begin_sum(self):
        self.sum_mass = 0

    def sum_coefficient(self, left, right):
        self.cost += charge(left, right) + 5
        result = left + right
        self.sum_mass += abs(result)
        self.updates += 1
        assert self.sum_mass < self.limit
        return result


def tracker_call(method, args):
    return ast.Call(
        ast.Attribute(ast.Name("_tracker", ast.Load()), method, ast.Load()), args, []
    )


class Instrument(ast.NodeTransformer):
    def __init__(self, schoolbook):
        self.schoolbook = schoolbook
        self.writes = self.sums = 0

    def visit_Name(self, node):
        replacement = {
            "_convolution": "_instrumented",
            "_schoolbook_convolution": "_instrumented_schoolbook",
        }.get(node.id)
        return (
            ast.copy_location(ast.Name(replacement, node.ctx), node)
            if replacement
            else node
        )

    def visit_FunctionDef(self, node):
        node = self.generic_visit(node)
        node.name = "_instrumented_schoolbook" if self.schoolbook else "_instrumented"
        node.body.insert(
            0,
            ast.Expr(
                tracker_call(
                    "schoolbook_enter" if self.schoolbook else "enter",
                    [ast.Name("left", ast.Load()), ast.Name("right", ast.Load())],
                )
            ),
        )
        return node

    def visit_AugAssign(self, node):
        self.writes += 1
        assert isinstance(node.target, ast.Subscript)
        target, index = node.target.value, node.target.slice
        if self.schoolbook:
            assert isinstance(node.value, ast.BinOp) and isinstance(
                node.value.op, ast.Mult
            )
            args = [target, index, node.value.left, node.value.right]
            call = tracker_call("product", args)
        else:
            sign = -1 if isinstance(node.op, ast.Sub) else 1
            call = tracker_call(
                "write", [target, index, node.value, ast.Constant(sign)]
            )
        return ast.copy_location(ast.Expr(call), node)

    def visit_Assign(self, node):
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in {"left_sum", "right_sum"}
        ):
            self.sums += 1
            generator = node.value.args[0]
            assert (
                isinstance(generator, ast.GeneratorExp)
                and isinstance(generator.elt, ast.BinOp)
                and isinstance(generator.elt.op, ast.Add)
            )
            generator.elt = tracker_call(
                "sum_coefficient", [generator.elt.left, generator.elt.right]
            )
            return [
                ast.copy_location(ast.Expr(tracker_call("begin_sum", [])), node),
                node,
            ]
        return self.generic_visit(node)


def instrumented_python():
    namespace = dict(Polynomial=tuple, _KARATSUBA_THRESHOLD=64)
    for function, schoolbook in (
        (_schoolbook_convolution, True),
        (_convolution, False),
    ):
        tree = ast.parse(inspect.getsource(function))
        transformer = Instrument(schoolbook)
        transformed = ast.fix_missing_locations(transformer.visit(tree))
        assert transformer.writes == (1 if schoolbook else 3)
        assert transformer.sums == (0 if schoolbook else 2)
        exec(compile(transformed, "<instrumented signed source>", "exec"), namespace)
    return namespace


def model(skip, left, right):
    """Independent fixed-array model of the proved conservative projection."""
    if not left or not right:
        return (), 1, 1, 0
    if min(len(left), len(right)) < 64 or max(len(left), len(right)) > 2 * min(
        len(left), len(right)
    ):
        result = [0] * (len(left) + len(right) - 1)
        work = (
            3 * len(left) + sum(value != 0 for value in left) if skip else 4 * len(left)
        ) + 1
        updates = 0
        for i, lead in enumerate(left):
            if skip and lead == 0:
                continue
            for j, other in enumerate(right):
                product = lead * other
                work += charge(lead, other) + charge(result[i + j], product) + 5
                result[i + j] += product
                updates += 1
        return tuple(result), work, 1, updates
    offset = max(len(left), len(right)) // 2
    ll, lh, rl, rh = left[:offset], left[offset:], right[:offset], right[offset:]

    def sums(low, high):
        values, cost = [], 0
        for i in range(max(len(low), len(high))):
            a, b = low[i] if i < len(low) else 0, high[i] if i < len(high) else 0
            values.append(a + b)
            cost += charge(a, b) + 5
        return tuple(values), cost

    ls, lc = sums(ll, lh)
    rs, rc = sums(rl, rh)
    low, lw, ln, lu = model(skip, ll, rl)
    high, hw, hn, hu = model(skip, lh, rh)
    summed, sw, sn, su = model(skip, ls, rs)
    work, updates = 39 + lc + rc + lw + hw + sw, len(ls) + len(rs) + lu + hu + su

    def write(values, part, start, sign):
        nonlocal work, updates
        assert start + len(part) <= len(values)
        for i, coefficient in enumerate(part):
            work += (
                charge(sign, coefficient)
                + charge(values[start + i], sign * coefficient)
                + 5
            )
            values[start + i] += sign * coefficient
            updates += 1

    middle = list(summed)
    write(middle, low, 0, -1)
    write(middle, high, 0, -1)
    result = [0] * (len(left) + len(right) - 1)
    write(result, low, 0, 1)
    write(result, middle, offset, 1)
    write(result, high, 2 * offset, 1)
    return tuple(result), work, 1 + ln + hn + sn, updates


def command(*args):
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True, encoding="utf8"
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-4000:])


def main():
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    small = [
        tuple(v) for n in range(3) for v in itertools.product((-1, 0, 1), repeat=n)
    ]
    cases = list(itertools.product(small, repeat=2))
    shapes = (
        (0, 129),
        (1, 65),
        (63, 63),
        (64, 64),
        (65, 65),
        (64, 128),
        (65, 129),
        (127, 128),
        (128, 128),
        (129, 129),
        (255, 255),
        (257, 257),
        (513, 513),
        (257, 65),
        (129, 64),
    )
    rng = random.Random(0xA6B)
    for n, m in shapes:
        for bits in (1, 16, 128, 1024):
            cases.append(
                (
                    tuple(rng.randrange(-(1 << bits), 1 << bits) for _ in range(n)),
                    tuple(rng.randrange(-(1 << bits), 1 << bits) for _ in range(m)),
                )
            )
        cases.append(((0,) * n, (0,) * m))
    namespace = instrumented_python()
    expected = []
    python_nodes = cpp_nodes = python_updates = cpp_updates = equal_cases = 0
    for left, right in cases:
        actual = _convolution(left, right)
        tracker = Tracker(left, right)
        namespace["_tracker"] = tracker
        traced = namespace["_instrumented"](left, right)
        py, py_cost, py_nodes, py_updates = model(True, left, right)
        cpp, cpp_cost, cs_nodes, cs_updates = model(False, left, right)
        assert actual == traced == py == cpp
        assert (tracker.cost, tracker.nodes, tracker.updates) == (
            py_cost,
            py_nodes,
            py_updates,
        )
        assert py_nodes == cs_nodes
        width = max(len(left), len(right))
        depth = width.bit_length()
        b = (
            sum(map(abs, left)).bit_length()
            + sum(map(abs, right)).bit_length()
            + 3 * (depth + 1)
            + 1
        )
        unit = 2 * (2 * b + 1) ** 2 + 6
        assert (
            py_cost <= 64 * (width + 1) ** 2 * unit
            and cpp_cost <= 64 * (width + 1) ** 2 * unit
        )
        if len(left) == len(right):
            exact = 5000
            for level in range(1, depth + 1):
                exact = 3 * exact + 52 * 2**level
            assert exact + 104 * 2**depth == 5104 * 3**depth
            assert py_cost <= exact * unit and cpp_cost <= exact * unit
            equal_cases += 1
        python_nodes += py_nodes
        cpp_nodes += cs_nodes
        python_updates += py_updates
        cpp_updates += cs_updates
        expected.append(
            dict(
                values=list(map(str, cpp)),
                cost=str(cpp_cost),
                nodes=cs_nodes,
                updates=cs_updates,
            )
        )

    work = ROOT / "outputs/research/mathematics/schoof-karatsuba-host"
    work.mkdir(parents=True, exist_ok=True)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    start = source.index("    private static BigInteger[] SchoolbookConvolution(")
    split = source.index("    private static BigInteger[] Convolution(", start)
    end = source.index("    internal BigInteger[] Mul(", split)
    schoolbook, recursive = source[start:split], source[split:end]
    instrumented_schoolbook = schoolbook.replace(
        "SchoolbookConvolution(", "InstrumentedSchoolbook(", 1
    ).replace("{", "{\n        EnterSchoolbook(left,right);", 1)
    product = "result[i + j] += left[i] * right[j];"
    assert instrumented_schoolbook.count(product) == 1
    instrumented_schoolbook = instrumented_schoolbook.replace(
        product, "Product(result,i+j,left[i],right[j]);"
    )
    instrumented_recursive = (
        re.sub(r"\bConvolution\(", "InstrumentedConvolution(", recursive)
        .replace("SchoolbookConvolution(", "InstrumentedSchoolbook(")
        .replace("{", "{\n        Enter(left,right);", 1)
    )
    replacements = {
        "middle[i] -= low[i];": "Write(middle,i,low[i],-1);",
        "middle[i] -= high[i];": "Write(middle,i,high[i],-1);",
        "result[offset + i] += part[i];": "Write(result,offset+i,part[i],1);",
    }
    for original, replacement in replacements.items():
        assert instrumented_recursive.count(original) == 1
        instrumented_recursive = instrumented_recursive.replace(original, replacement)
    pattern = r"sum\[i\] = \(i < low.Length \? low\[i\] : 0\) \+\s*\(i < high.Length \? high\[i\] : 0\);"
    instrumented_recursive, count = re.subn(
        pattern,
        "PutSum(sum,i,(i<low.Length?low[i]:0),(i<high.Length?high[i]:0));",
        instrumented_recursive,
    )
    assert count == 1
    (work / "NativeKaratsuba.cs").write_text(
        "using System.Numerics;\ninternal static class NativeKaratsuba {\n"
        + schoolbook
        + recursive
        + instrumented_schoolbook
        + instrumented_recursive
        + WRAPPER
        + "}\n",
        encoding="utf8",
    )
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    project = work / "KaratsubaWork.csproj"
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
        equalLengthCases=equal_cases,
        pythonNodes=python_nodes,
        csharpNodes=cpp_nodes,
        pythonUpdates=python_updates,
        csharpUpdates=cpp_updates,
        largestInputLength=max(len(v) for pair in cases for v in pair),
        largestInputCoefficientBits=max(
            abs(x).bit_length() for pair in cases for v in pair for x in v
        ),
        nativeMethodsSourceSha256=sha256((schoolbook + recursive).encode()).hexdigest(),
        scope="Exact original Python/C# signed source convolutions, source-instrumented copies and independent fixed-array models agree. Every reached input, raw product, signed write and padded-sum prefix is checked against the root envelope. Projected costs and recursive node/update counts agree exactly with their corresponding models; sign multiplication is deliberately overcharged for native assignment writes. Universal quadratic and sharper equal-length recurrence bounds pass. Universal correctness and final-normalization costs are supplied by Lean, not finite sampling. No compiler, allocator or full-counter complexity claim.",
    )
    (ROOT / "docs/benchmarks/schoof-karatsuba-work-checks.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(cases)} recursive signed pairs; {python_nodes} nodes per host; {python_updates}/{cpp_updates} projected update visits; all write, height and cost bounds"
    )


if __name__ == "__main__":
    entrypoint(main)
