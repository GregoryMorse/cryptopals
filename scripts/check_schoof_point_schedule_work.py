"""Source-order projective arithmetic blocks and retained generated work."""

# Source slices preserve the arithmetic bodies; guards/queries delimit blocks.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import random
import re
import textwrap
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_schoof_pair_primitive_work as primitive
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import source_slice

from Python.Set8 import schoof

pair = primitive.pair
MODULES = (
    "SchoofReachedWork",
    "SchoofPointRuntime",
    "SchoofPointArithmetic",
    "SchoofPointRegisters",
    "SchoofPointSchedules",
    "SchoofPointScheduleBounds",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_point_schedule_work.py",)
        + primitive.SOURCES
        + tuple(f"lean/{module}.lean" for module in MODULES)
    )
)
ZERO = ((), ())


def programs():
    source = (ROOT / "lean/SchoofPointSchedules.lean").read_text(encoding="utf8")
    blocks = {}
    for name, body in re.findall(
        r"def (\w+) : List Instruction := \[(.*?)\]", source, re.S
    ):
        # Explicit delimiter parsing avoids accepting omitted or extra instructions.
        rows = []
        for cell in re.findall("\u27e8(.*?)\u27e9", body):
            destination, operation = cell.split(",.")
            words = operation.split()
            rows.append((int(destination), words[0], *(int(v) for v in words[1:])))
        assert len(rows) == body.count("\u27e8") and rows
        blocks[name] = rows
    assert set(blocks) == {
        "doubleBody",
        "csharpFront",
        "distinctTail",
        "pythonH",
        "pythonR",
        "sameX",
        "sameY",
    }
    return {
        "double": (blocks["doubleBody"], (23, 27, 29)),
        "front": (blocks["csharpFront"], (18, 19, None)),
        "distinct": (blocks["csharpFront"] + blocks["distinctTail"], (26, 30, 32)),
        "pythonH": (blocks["pythonH"], (14, None, None)),
        "pythonR": (blocks["pythonH"] + blocks["pythonR"], (14, 19, None)),
        "sameX": (blocks["sameX"], (14, None, None)),
        "sameY": (blocks["sameX"] + blocks["sameY"], (14, 19, None)),
    }


def python_blocks():
    def compile_block(method, kept, returned=None):
        tree = ast.parse(textwrap.dedent(inspect.getsource(method)))
        fn = tree.body[0]
        fn.decorator_list = []
        fn.body = kept
        if returned:
            fn.body.append(ast.Return(ast.parse(returned, mode="eval").body))
        tree = ast.fix_missing_locations(tree)
        namespace = dict(method.__globals__)
        exec(compile(tree, inspect.getsourcefile(method), "exec"), namespace)
        return namespace[fn.name]

    double = (
        ast.parse(textwrap.dedent(inspect.getsource(schoof._TorsionRing.double)))
        .body[0]
        .body
    )
    assert isinstance(double[1], ast.If)
    addition = (
        ast.parse(textwrap.dedent(inspect.getsource(schoof._TorsionRing.add_points)))
        .body[0]
        .body
    )
    assert all(isinstance(addition[n], ast.If) for n in (2, 3, 12))
    component = (
        ast.parse(
            textwrap.dedent(inspect.getsource(schoof._TorsionComponent.add_points))
        )
        .body[0]
        .body
    )
    assert all(isinstance(component[n], ast.If) for n in (0, 1, 5))
    same = (
        ast.parse(
            textwrap.dedent(inspect.getsource(schoof._TorsionComponent.same_point))
        )
        .body[0]
        .body
    )
    assert isinstance(same[2], ast.If) and isinstance(same[6], ast.If)
    return {
        "double": compile_block(schoof._TorsionRing.double, double[:1] + double[2:]),
        "front": compile_block(
            schoof._TorsionRing.add_points,
            addition[:2] + addition[4:12],
            "(h,r,self.zero)",
        ),
        "distinct": compile_block(
            schoof._TorsionRing.add_points,
            addition[:2] + addition[4:12] + addition[13:],
        ),
        "pythonH": compile_block(
            schoof._TorsionComponent.add_points,
            component[2:5],
            "(h,self.zero,self.zero)",
        ),
        "pythonR": compile_block(
            schoof._TorsionComponent.add_points,
            component[2:5] + component[5].body[:1],
            "(h,r,self.zero)",
        ),
        "sameX": compile_block(
            schoof._TorsionComponent.same_point,
            same[3:6],
            "(x_difference,self.zero,self.zero)",
        ),
        "sameY": compile_block(
            schoof._TorsionComponent.same_point,
            same[3:6] + same[7:8],
            "(x_difference,y_difference,self.zero)",
        ),
    }


def native_harness(work):
    project, config, _ = primitive.native_harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    double = source_slice(
        source,
        "    internal TorsionPoint Double(",
        "    internal TorsionPoint AddPoints(",
    )
    double = double.replace(" Double(", " DoubleBody(", 1)
    guard = "        if (IsZero(z) || IsZero(y)) return Infinity;\n"
    assert double.count(guard) == 1
    double = double.replace(guard, "")
    add = source_slice(
        source,
        "    internal TorsionPoint AddPoints(",
        "    internal TorsionPoint ScalePoint(",
    )
    guard1 = "        if (IsZero(z1)) return right;\n"
    guard2 = "        if (IsZero(z2)) return left;\n"
    guard3 = "        if (IsZero(h)) return IsZero(r) ? Double(left) : Infinity;\n"
    assert all(add.count(g) == 1 for g in (guard1, guard2, guard3))
    unguarded = add.replace(guard1, "").replace(guard2, "")
    front = (
        unguarded[: unguarded.index(guard3)] + "        return new(h,r,Zero);\n    }\n"
    )
    front = front.replace(" AddPoints(", " Front(", 1)
    distinct = unguarded.replace(guard3, "").replace(" AddPoints(", " Distinct(", 1)
    same = source_slice(
        source, "    internal bool SamePoint(", "\n}\n\ninternal static class Schoof"
    )
    before, _, after = same.partition("        TorsionElement z1sq")
    assert before and after
    same = (
        before[: before.index("        bool leftZero")]
        + "        TorsionElement z1sq"
        + after
    )
    xline = next(line for line in same.splitlines() if "if (!IsZero(" in line)
    yline = next(line for line in same.splitlines() if "return IsZero(" in line)
    xexpr = xline.strip().removeprefix("if (!IsZero(").removesuffix(")) return false;")
    yexpr = yline.strip().removeprefix("return IsZero(").removesuffix(");")
    xbody = (
        same[: same.index(xline)]
        + "        return new("
        + xexpr
        + ",Zero,Zero);\n    }\n"
    )
    xbody = xbody.replace("internal bool SamePoint(", "internal TorsionPoint SameX(", 1)
    ybody = same.replace(xline, "        TorsionElement xDifference=" + xexpr + ";")
    ybody = ybody.replace(yline, "        return new(xDifference," + yexpr + ",Zero);")
    ybody = ybody.replace("internal bool SamePoint(", "internal TorsionPoint SameY(", 1)
    bodies = double + front + distinct + xbody + ybody
    observed = re.sub(
        r"\b(DoubleBody|Front|Distinct|SameX|SameY|Add|Sub|Mul|Scale)\(",
        lambda m: "Observed" + m[1] + "(",
        bodies,
    )
    observed = observed.replace("CurveA", "ObservedCurveA")
    getter = source_slice(
        source, "    private TorsionElement CurveA =>", "    private BigInteger[]? _f;"
    )
    extra = r"""
private TorsionElement ObservedCurveA {get{Observe.Put("C-input",new[]{a});var r=Reduce([a]);Observe.Put("C-value",r);Observe.Put("C-cache",PlainCache);return new(r,[]);}}
internal TorsionPoint Block(string kind,TorsionPoint l,TorsionPoint r,bool observed)=>(kind,observed) switch{
("double",false)=>DoubleBody(l),("double",true)=>ObservedDoubleBody(l),
("front",false)=>Front(l,r),("front",true)=>ObservedFront(l,r),
("distinct",false)=>Distinct(l,r),("distinct",true)=>ObservedDistinct(l,r),
("sameX",false)=>SameX(l,r),("sameX",true)=>ObservedSameX(l,r),
("sameY",false)=>SameY(l,r),("sameY",true)=>ObservedSameY(l,r),_=>throw new Exception(kind)};
"""
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(marker, getter + bodies + observed + extra + marker)
    record = next(
        line for line in source.splitlines() if "record struct TorsionPoint(" in line
    )
    code += "\n" + record + "\n"
    path.write_text(code, encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    return project, config, sha256(code.encode()).hexdigest()


PROGRAM = r"""
using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
static BigInteger[] V(JsonElement x)=>x.EnumerateArray().Select(v=>BigInteger.Parse(v.GetString()!)).ToArray();
static TorsionElement E(JsonElement x)=>new(V(x[0]),V(x[1]));
static TorsionPoint P(JsonElement x)=>new(E(x[0]),E(x[1]),E(x[2]));
static object EOut(TorsionElement x)=>new[]{x.Constant.Select(v=>v.ToString()).ToArray(),x.TimesY.Select(v=>v.ToString()).ToArray()};
static object POut(TorsionPoint x)=>new[]{EOut(x.X),EOut(x.Y),EOut(x.Z)};
static bool Same(TorsionElement x,TorsionElement y)=>x.Constant.SequenceEqual(y.Constant)&&x.TimesY.SequenceEqual(y.TimesY);
static bool SamePoint(TorsionPoint x,TorsionPoint y)=>Same(x.X,y.X)&&Same(x.Y,y.Y)&&Same(x.Z,y.Z);
List<object> sessions=[];
foreach(var row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[2].GetString()!),b=BigInteger.Parse(row[3].GetString()!);
 NativeRing plain=new(p,V(row[1])),observed=new(p,V(row[1]));plain.Configure(a,b);observed.Configure(a,b);
 List<object> replies=[];
 foreach(var request in row[4].EnumerateArray()){
  string kind=request[0].GetString()!;TorsionPoint l=P(request[1]),r=P(request[2]);
  var expected=plain.Block(kind,l,r,false);Observe.Events=[];var actual=observed.Block(kind,l,r,true);
  if(!SamePoint(expected,actual)||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady)throw new Exception("block instrumentation mismatch");
  replies.Add(new{point=POut(actual),cache=observed.PlainCache.Select(v=>v.ToString()).ToArray(),ready=observed.ObservedReady,events=Observe.Events});
 }
 sessions.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(sessions));
"""


def shape(program):
    return Counter(row[1] for row in program)


def models(machine, a, program, left, right):
    registers = {n: value for n, value in enumerate(left + right)}
    events, total, bound = [], 0, 0
    h, d, w = machine.h, len(machine.m) - 1, machine.width
    before = pair.miss_budget(h, d, w) if machine.f is None else 0
    for destination, operation, *args in program:
        if operation == "coefficient":
            if machine.csharp:
                value, machine.cache, work = pair.reduction(
                    machine.p, machine.m, (a,), machine.cache, True
                )
                trace = [
                    event("C-input", (a,)),
                    event("C-value", value),
                    event("C-cache", machine.cache),
                ]
                work += 1 + 2 + 2
            else:
                value = pair.manual_power(
                    machine.p, machine.m, machine.cubic, ((a,), ()), 1
                )[0]
                trace, work = [], 2
            result = value, ()
            fee = pair.dispatch_budget(h, h, w, d, 2 * w) + w + 4
        elif operation == "mul":
            lhs, rhs = registers[args[0]], registers[args[1]]
            result, machine.cache, machine.f, trace, work = pair.pair_step(
                machine.p,
                machine.m,
                machine.cubic,
                lhs,
                rhs,
                machine.cache,
                machine.f,
                machine.csharp,
                h,
                w,
            )
            fee = pair.unit_budget(h, d, w)
        else:
            lhs = registers[args[0]]
            rhs = registers[args[1]] if operation in ("add", "sub") else ZERO
            scalar = args[1] if operation == "scale" else 0
            result = machine.invoke(operation, lhs, rhs, scalar)
            trace, work = machine.trace, machine.work
            if operation == "add":
                fee = 2 * pair.sum_budget(h, d, w) + 4
            elif operation == "sub":
                fee = (
                    2 * primitive.neg_budget(h, w)
                    + 4
                    + 2 * pair.sum_budget(h, d, w)
                    + 4
                    + 2
                )
            else:
                fee = (
                    pair.unit_budget(h, d, w)
                    + (abs(scalar).bit_length() + h + 1) ** 2
                    + 6
                )
        assert work <= fee + before
        registers[destination] = result
        assert all(
            pair.normalize(machine.p, v) == tuple(v) and len(v) <= d for v in result
        )
        events.extend(trace)
        total += work + 2
        bound += fee + 2
    after = pair.miss_budget(h, d, w) if machine.f is None else 0
    assert total + after <= bound + before
    assert len(machine.cache) <= 2 * w and not machine.units
    return registers, events, total, bound


def cases():
    rng = random.Random(0x57A71)
    for p, degree in [
        (2, 1),
        (3, 2),
        (5, 3),
        (17, 7),
        (257, 95),
        (257, 96),
        (257, 97),
        (2**127 - 1, 2),
    ]:
        modulus = (-1 % p,) + (0,) * (degree - 1) + (1,)
        a = -(p << 6) + 7
        b = (p << 5) + 11

        # Canonical points need not lie on the curve: these block identities are universal.
        def value(p=p, degree=degree):
            return tuple(
                pair.normalize(
                    p, tuple(rng.randrange(p) for _ in range(min(degree, 3)))
                )
            ), tuple(
                pair.normalize(
                    p, tuple(rng.randrange(p) for _ in range(min(degree, 2)))
                )
            )

        left, right = tuple(value() for _ in range(3)), tuple(value() for _ in range(3))
        calls = [
            [name, left, right]
            for _ in range(2)
            for name in ("double", "front", "distinct", "sameX", "sameY")
        ]
        yield [
            str(p),
            list(map(str, modulus)),
            str(a),
            str(b),
            [
                [
                    name,
                    [[list(map(str, v)) for v in e] for e in lhs],
                    [[list(map(str, v)) for v in e] for e in rhs],
                ]
                for name, lhs, rhs in calls
            ],
        ]


def point(value):
    return tuple(tuple(tuple(map(int, v)) for v in coordinate) for coordinate in value)


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    plans, functions = programs(), python_blocks()
    work = ROOT / "outputs/research/schoof-point-schedule-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = native_harness(work)
    matrix, replies = work / "cases.json", work / "replies.json"
    rows = list(cases())
    matrix.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/NewtonCacheWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    counts = {"python": Counter(), "csharp": Counter()}
    projected = Counter()
    calls = Counter()
    for row, responses in zip(rows, native, strict=True):
        p, a, b = int(row[0]), int(row[2]), int(row[3])
        modulus = tuple(map(int, row[1]))
        plain = schoof._TorsionComponent(p, a, b, modulus)
        observed = primitive.PythonObserve(p, a, b, modulus).observe()
        machines = {
            name: primitive.Machine(p, modulus, (b, a, 0, 1), name == "csharp")
            for name in counts
        }
        tests = [
            (name, point(lhs), point(rhs), response)
            for (name, lhs, rhs), response in zip(row[4], responses, strict=True)
        ]
        # Independent Python wrapper blocks retain their right/left operand order.
        left, right = tests[0][1:3]
        tests.extend(
            (name, left, right, None)
            for _ in range(2)
            for name in ("pythonH", "pythonR")
        )
        for name, left, right, response in tests:
            body = functions[name]
            observed.trace = []
            arguments = (left,) if name == "double" else (left, right)
            expected = body(plain, *arguments)
            actual = body(observed, *arguments)
            assert actual == expected, (name, p)
            program, output = plans[name]
            for language, machine in machines.items():
                if response is None and language == "csharp":
                    continue
                registers, trace, cost, _ = models(machine, a, program, left, right)
                calculated = tuple(
                    registers[i] if i is not None else ZERO for i in output
                )
                assert calculated == expected, (language, name, p)
                assert trace == (
                    observed.trace if language == "python" else response["events"]
                ), (language, name, p)
                cache = (
                    observed.polys._reverse_inverse
                    if language == "python"
                    else tuple(map(int, response["cache"]))
                )
                assert tuple(machine.cache) == tuple(cache)
                if language == "csharp":
                    assert point(response["point"]) == calculated and response[
                        "ready"
                    ] == (machine.f is not None)
                calls[language] += 1
                counts[language].update(e["kind"] for e in trace)
                projected[language] += cost
    assert calls == {"python": 112, "csharp": 80}
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        sessionsPerLanguage=len(rows),
        calls=dict(calls),
        scheduleShapes={name: dict(shape(code)) for name, (code, _) in plans.items()},
        traceEventCounts={name: dict(c) for name, c in counts.items()},
        projectedWork={name: str(n) for name, n in projected.items()},
        sourceSha256=pins,
        nativeSourceSha256=native_hash,
        completeStraightLineScheduleCost=True,
        originalSourceArithmeticSlices=True,
        coefficientReadBeforeInnerSquare=True,
        retainedReducerAndCubicState=True,
        fullProjectiveAttemptCost=False,
        fullSchoofCost=False,
        fullSEACost=False,
        scope="Deterministic source-order arithmetic blocks only. Original and instrumented Python/C# arithmetic slices agree with independently generated register execution, all polynomial/pair operand/value/cache traces and full elementary work. Guard/query boundaries delimit these blocks; this does not certify complete branching point calls or a complete trace attempt. The separate query-probe theorems include failed norm inverses and retained prefix work. Python wrapper h/r blocks retain their different operand order; C# front evaluates r before its h query. Manual reduction/convolution alternatives validate native routes. No protocol or distribution claim.",
    )
    destination = ROOT / "docs/benchmarks/schoof-point-schedule-work-checks.json"
    destination.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(
        json.dumps(
            {
                k: v
                for k, v in receipt.items()
                if k not in ("sourceSha256", "traceEventCounts")
            }
        )
    )


if __name__ == "__main__":
    entrypoint(main)
