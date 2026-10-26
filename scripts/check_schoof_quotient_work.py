"""Check literal source rows against the proved polynomial bit-work models."""

# The C# source slices and isolated harness intentionally retain native formatting.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import itertools
import json
import random
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint

sys.path.insert(0, str(ROOT))
from Python.Set8.division_polynomials import (  # noqa: E402
    _divide_with_inverse,
    divide,
    normalize,
)
from Python.Set8.schoof import _PolynomialQuotient  # noqa: E402

MODULES = (
    "SchoofTrimWork",
    "SchoofCanonicalCoefficients",
    "SchoofSubtractionRowWork",
    "SchoofReductionSweepWork",
    "SchoofDivisionLoopWork",
    "SchoofDivisionWrapperWork",
    "SchoofReductionWrapperWork",
)
SOURCES = (
    "scripts/check_schoof_quotient_work.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/schoof.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
    "lean/EuclidInverseWork.lean",
    "lean/SchoofIntBridge.lean",
) + tuple(f"lean/{name}.lean" for name in MODULES)


def charge(left, right):
    return (abs(left).bit_length() + abs(right).bit_length() + 1) ** 2


class Tracker:
    def __init__(self, prime, division):
        self.prime, self.division = prime, division
        self.cost = 1
        self.visits = self.rows = self.updates = self.pops = self.checks = 0
        self.offsets = []

    def visit(self):
        self.visits += 1
        self.cost += 3

    def row(self, offset):
        self.rows += 1
        self.offsets.append(offset)
        self.cost += 7 if self.division else 1

    def update(self, value, lead, coefficient):
        assert all(0 <= x < self.prime for x in (value, lead, coefficient))
        product, difference = lead * coefficient, value - lead * coefficient
        assert abs(product) < self.prime**2 and abs(difference) < self.prime**2
        self.cost += (
            charge(lead, coefficient)
            + charge(value, product)
            + charge(difference, self.prime)
            + 7
        )
        self.updates += 1
        return difference % self.prime

    def factor(self, top, inverse):
        assert 0 <= top < self.prime and 0 <= inverse < self.prime
        self.cost += charge(top, inverse) + charge(top * inverse, self.prime) + 4
        return top * inverse % self.prime

    def trim_begin(self):
        if self.division:
            self.checks += 1
            self.cost += 1

    def pop(self):
        if self.division:
            self.pops += 1
            self.checks += 1
            self.cost += 1

    def stats(self):
        return dict(
            cost=str(self.cost),
            visits=self.visits,
            rows=self.rows,
            updates=self.updates,
            pops=self.pops,
            checks=self.checks,
            offsets=self.offsets,
        )


def call(name, args=()):
    return ast.Call(
        ast.Attribute(ast.Name("_tracker", ast.Load()), name, ast.Load()),
        list(args),
        [],
    )


class Instrument(ast.NodeTransformer):
    def __init__(self, division):
        self.division = division
        self.update_sites = self.factor_sites = self.row_sites = self.pop_sites = 0

    def visit_Assign(self, node):
        self.generic_visit(node)
        value = node.value
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mod):
            if isinstance(value.left, ast.BinOp) and isinstance(value.left.op, ast.Sub):
                product = value.left.right
                assert isinstance(product, ast.BinOp) and isinstance(
                    product.op, ast.Mult
                )
                node.value = call(
                    "update", [value.left.left, product.left, product.right]
                )
                self.update_sites += 1
            elif node.targets[0].id == "factor":
                node.value = call("factor", [value.left.left, value.left.right])
                self.factor_sites += 1
        return node

    def visit_For(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Tuple):
            self.row_sites += 1
            offset = (
                ast.Name("offset", ast.Load())
                if self.division
                else ast.BinOp(
                    ast.Name("index", ast.Load()),
                    ast.Sub(),
                    ast.Attribute(ast.Name("self", ast.Load()), "degree", ast.Load()),
                )
            )
            return [ast.Expr(call("row", [offset])), node]
        node.body.insert(0, ast.Expr(call("visit")))
        return node

    def visit_While(self, node):
        self.generic_visit(node)
        if isinstance(node.test, ast.BoolOp):
            self.pop_sites += 1
            node.body.insert(0, ast.Expr(call("pop")))
            return [ast.Expr(call("trim_begin")), node]
        return node


def instrument(function, division):
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    transformer = Instrument(division)
    transformer.visit(tree)
    assert (
        transformer.update_sites == transformer.row_sites == transformer.pop_sites == 1
    )
    assert transformer.factor_sites == int(division)
    namespace = dict(function.__globals__)
    exec(
        compile(
            ast.fix_missing_locations(tree), "<instrumented polynomial math>", "exec"
        ),
        namespace,
    )
    return namespace[function.__name__], namespace


def model(prime, right, left, division, trim_first=False):
    values = list(
        normalize(left, prime) if division or trim_first else [x % prime for x in left]
    )
    tracker = Tracker(prime, division)
    inverse = pow(right[-1], -1, prime)
    modulus = tuple(x * inverse % prime for x in right)
    quotient = [0] * max(0, len(values) - len(right) + 1)
    if division:
        initial_length = len(values)
        while len(values) >= len(right):
            offset = len(values) - len(right)
            factor = tracker.factor(values[-1], inverse)
            quotient[offset] = factor
            tracker.row(offset)
            for i, coefficient in enumerate(right):
                values[offset + i] = tracker.update(
                    values[offset + i], factor, coefficient
                )
            tracker.trim_begin()
            while values and not values[-1]:
                tracker.pop()
                values.pop()
        assert tracker.pops + len(values) == initial_length
        assert tracker.checks == tracker.pops + tracker.rows
        result = [
            list(map(str, normalize(tuple(quotient), prime))),
            list(map(str, values)),
        ]
    else:
        degree = len(right) - 1
        for index in reversed(range(degree, len(values))):
            tracker.visit()
            if values[index]:
                tracker.row(index - degree)
                lead = values[index]
                for i, coefficient in enumerate(modulus[:-1]):
                    values[index - degree + i] = tracker.update(
                        values[index - degree + i], lead, coefficient
                    )
        result = list(map(str, normalize(tuple(values[:degree]), prime)))
    return result, tracker


CS_TRACKER = r"""
internal sealed class Tracker(BigInteger prime,bool division) {
    internal static Tracker Current=null!;
    private BigInteger Cost=1;
    private int Visits,Rows,Updates,Pops,Checks;
    private readonly List<int> Offsets=[];
    private static BigInteger Charge(BigInteger a,BigInteger b)=>BigInteger.Pow(BigInteger.Abs(a).GetBitLength()+BigInteger.Abs(b).GetBitLength()+1,2);
    internal void Visit(){Visits++;Cost+=3;}
    internal void Row(int offset){Rows++;Offsets.Add(offset);Cost+=division?7:1;}
    internal BigInteger Update(BigInteger value,BigInteger lead,BigInteger coefficient){
        if(value<0||value>=prime||lead<0||lead>=prime||coefficient<0||coefficient>=prime)throw new Exception("Canonical row");
        BigInteger product=lead*coefficient,difference=value-product;
        if(BigInteger.Abs(product)>=prime*prime||BigInteger.Abs(difference)>=prime*prime)throw new Exception("Operand height");
        Cost+=Charge(lead,coefficient)+Charge(value,product)+Charge(difference,prime)+7;Updates++;
        return NumberTheory.Mod(difference,prime);
    }
    internal BigInteger Factor(BigInteger top,BigInteger inverse){
        if(top<0||top>=prime||inverse<0||inverse>=prime)throw new Exception("Canonical factor");
        Cost+=Charge(top,inverse)+Charge(top*inverse,prime)+4;return top*inverse%prime;
    }
    internal void TrimBegin(){Checks++;Cost++;}
    internal void Pop(){Pops++;Checks++;Cost++;}
    internal object Stats()=>new{cost=Cost.ToString(),visits=Visits,rows=Rows,updates=Updates,pops=Pops,checks=Checks,offsets=Offsets};
}
"""
CS_PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
    BigInteger prime=BigInteger.Parse(row[0].GetString()!);
    BigInteger[] right=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    BigInteger[] left=row[2].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    var field=new NativeField(prime);var ring=new NativeReduction(prime,right);
    BigInteger[] original=ring.ReduceSchoolbook(left);
    Tracker.Current=new(prime,false);BigInteger[] observed=ring.InstrumentedReduction(left);
    if(!original.SequenceEqual(observed))throw new Exception("Changed reduction");
    object reductionStats=Tracker.Current.Stats();
    var actual=field.Div(left,right);
    Tracker.Current=new(prime,true);var instrumented=field.InstrumentedDiv(left,right);
    if(!actual.Quotient.SequenceEqual(instrumented.Quotient)||!actual.Remainder.SequenceEqual(instrumented.Remainder))throw new Exception("Changed division");
    results.Add(new{reduction=original.Select(x=>x.ToString()).ToArray(),reductionStats,
        division=new[]{actual.Quotient.Select(x=>x.ToString()).ToArray(),actual.Remainder.Select(x=>x.ToString()).ToArray()},divisionStats=Tracker.Current.Stats()});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""


def source_slice(text, first, after):
    start = text.index(first)
    return text[start : text.index(after, start)]


def write_harness(work):
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    field = source_slice(
        source, "    internal BigInteger Prime", "    internal BigInteger[] Add("
    )
    division = source_slice(
        source, "    internal (BigInteger[] Quotient", "    internal BigInteger[] Gcd("
    )
    reduction = source_slice(
        source,
        "    internal BigInteger[] ReduceSchoolbook(",
        "    private BigInteger[] InverseReversedModulus(",
    )
    checked_div = division.replace(" Div(", " InstrumentedDiv(", 1)
    replacements = {
        "Mod(remainder[^1] * inverse)": "Tracker.Current.Factor(remainder[^1],inverse)",
        "            for (int i = 0; i < right.Length; i++)": "            Tracker.Current.Row(offset);\n            for (int i = 0; i < right.Length; i++)",
        "Mod(remainder[offset + i] - factor * right[i])": "Tracker.Current.Update(remainder[offset+i],factor,right[i])",
        "            while (remainder.Count > 0 && remainder[^1].IsZero) remainder.RemoveAt(remainder.Count - 1);": "            Tracker.Current.TrimBegin();\n            while(remainder.Count>0 && remainder[^1].IsZero){Tracker.Current.Pop();remainder.RemoveAt(remainder.Count-1);}",
    }
    for original, replacement in replacements.items():
        assert checked_div.count(original) == 1
        checked_div = checked_div.replace(original, replacement)
    checked_reduction = reduction.replace(
        " ReduceSchoolbook(", " InstrumentedReduction(", 1
    )
    replacements = {
        "            BigInteger leading = values[index];": "            Tracker.Current.Visit();\n            BigInteger leading = values[index];",
        "            for (int offset = 0; offset < degree; offset++)": "            Tracker.Current.Row(index-degree);\n            for (int offset = 0; offset < degree; offset++)",
        "_polys.Mod(\n                    values[index - degree + offset] - leading * _modulus[offset])": "Tracker.Current.Update(values[index-degree+offset],leading,_modulus[offset])",
    }
    for original, replacement in replacements.items():
        assert checked_reduction.count(original) == 1
        checked_reduction = checked_reduction.replace(original, replacement)
    number_source = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    inverse = source_slice(
        number_source,
        "    public static BigInteger Mod(",
        "    public static BigInteger GcdManual(",
    )
    classes = (
        "using System.Numerics;\ninternal sealed class NativeField(BigInteger prime){\n"
        + field
        + division
        + checked_div
        + "}\n"
    )
    classes += "internal sealed class NativeReduction {private readonly NativeField _polys;private readonly BigInteger[] _modulus;\n"
    classes += "internal NativeReduction(BigInteger p,BigInteger[] m){_polys=new(p);BigInteger inv=NumberTheory.Inverse(m[^1],p);_modulus=m.Select(x=>NumberTheory.Mod(x*inv,p)).ToArray();}\n"
    classes += (
        reduction
        + checked_reduction
        + "}\ninternal static class NumberTheory{\n"
        + inverse
        + "}\n"
        + CS_TRACKER
    )
    (work / "Native.cs").write_text(classes, encoding="utf8")
    (work / "Program.cs").write_text(CS_PROGRAM, encoding="utf8")
    project = work / "QuotientWork.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    return (
        project,
        config,
        sha256((field + division + reduction + inverse).encode()).hexdigest(),
    )


def command(*args):
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True
    )
    if result.returncode:
        raise RuntimeError(f"{result.stdout}\n{result.stderr}")


def cases():
    # Exhaust all small signed dividends, canonical divisors and several prime fields.
    for prime in (2, 3, 5):
        for degree in range(3):
            for prefix in itertools.product(range(min(2, prime)), repeat=degree):
                for lead in range(1, prime):
                    for length in range(4):
                        for left in itertools.product((-1, 0, 1), repeat=length):
                            yield prime, (*prefix, lead), left
    rng = random.Random(0xA6C1)
    for prime in (17, 257, 65537, 2**127 - 1):
        for degree in (0, 1, 2, 7, 31, 96, 127):
            right = tuple(rng.randrange(prime) for _ in range(degree)) + (
                rng.randrange(1, prime),
            )
            for length in {0, degree, degree + 1, 2 * degree + 5}:
                left = tuple(
                    0 if rng.randrange(4) == 0 else rng.randrange(-(2**255), 2**255)
                    for _ in range(length)
                )
                yield prime, right, left
                yield prime, right, (*left, 0, prime, 0)


def main():
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    reduction, reduction_ns = instrument(_PolynomialQuotient._reduce_schoolbook, False)
    division, division_ns = instrument(_divide_with_inverse, True)
    matrix, expected = [], []
    totals = dict(
        pythonRows=0,
        csharpRows=0,
        pythonUpdates=0,
        csharpUpdates=0,
        divisionRows=0,
        divisionPops=0,
        differingPreparationVisits=0,
    )
    for prime, right, left in cases():
        matrix.append([str(prime), list(map(str, right)), list(map(str, left))])
        py_result, py = model(prime, right, left, False)
        cs_result, cs = model(prime, right, left, False, True)
        div_result, div = model(prime, right, left, True)
        assert py_result == cs_result
        reduction_ns["_tracker"] = observed = Tracker(prime, False)
        ring = _PolynomialQuotient(prime, right)
        actual = reduction(ring, left)
        assert actual == ring._reduce_schoolbook(left) == tuple(map(int, py_result))
        assert observed.stats() == py.stats()
        division_ns["_tracker"] = observed = Tracker(prime, True)
        actual_div = division(left, right, prime, pow(right[-1], -1, prime))
        assert (
            actual_div
            == divide(left, right, prime)
            == tuple(tuple(map(int, x)) for x in div_result)
        )
        assert observed.stats() == div.stats()
        bits, degree = prime.bit_length(), len(right) - 1
        update_budget = (2 * bits + 1) ** 2 + 2 * (3 * bits + 1) ** 2 + 7
        row_budget = (
            (2 * bits + 1) ** 2
            + (3 * bits + 1) ** 2
            + 4
            + (degree + 1) * update_budget
            + 8
        )
        for tracker, count in ((py, len(left)), (cs, len(normalize(left, prime)))):
            assert tracker.visits == max(0, count - degree)
            assert (
                tracker.rows <= tracker.visits
                and tracker.updates == tracker.rows * degree
            )
            assert (
                tracker.cost
                <= max(0, count - degree) * (degree * update_budget + 4) + 1
            )
        count = len(normalize(left, prime))
        assert div.rows <= max(0, count - degree) and div.updates == div.rows * len(
            right
        )
        assert all(a > b for a, b in itertools.pairwise(div.offsets))
        assert all(0 <= offset < max(0, count - degree) for offset in div.offsets)
        assert div.cost <= div.rows * row_budget + div.pops + 1
        totals["pythonRows"] += py.rows
        totals["csharpRows"] += cs.rows
        totals["pythonUpdates"] += py.updates
        totals["csharpUpdates"] += cs.updates
        totals["divisionRows"] += div.rows
        totals["divisionPops"] += div.pops
        totals["differingPreparationVisits"] += py.visits != cs.visits
        expected.append(
            dict(
                reduction=cs_result,
                reductionStats=cs.stats(),
                division=div_result,
                divisionStats=div.stats(),
            )
        )
    work = ROOT / "outputs/research/mathematics/schoof-quotient-host"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = write_harness(work)
    inputs, outputs = work / "input.json", work / "output.json"
    encoded = json.dumps(matrix)
    inputs.write_text(encoded, encoding="utf8")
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
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        inputSha256=sha256(encoded.encode()).hexdigest(),
        nativeMethodsSourceSha256=native_hash,
        cases=len(matrix),
        **totals,
        scope="Literal original Python/C# schoolbook reductions and nonmonic divisions agree with source-instrumented copies and independent array models. Every reached multiply/subtract operand is canonical and below p^2 before modulo; exact rows, updates, offsets, pops and loop charges agree. Both preparation policies and zero rows are covered. Universal correctness, normalization/manual-inverse costs and complete bit-work budgets are Lean theorems; finite checks are supplementary. No protocol, compiler or native timing claim.",
    )
    (ROOT / "docs/benchmarks/schoof-quotient-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(f"PASS {len(matrix)} quotient/division cases; {totals}")


if __name__ == "__main__":
    entrypoint(main)
