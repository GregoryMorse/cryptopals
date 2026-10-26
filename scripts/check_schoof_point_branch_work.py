"""Full mathematical point branches, split coordinates and retained work."""

# Native source slices preserve the production arithmetic bodies.
# ruff: noqa: E501
from __future__ import annotations

import ast
import copy
import inspect
import json
import random
import re
import textwrap
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256

import check_schoof_point_schedule_work as blocks
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import source_slice

primitive, pair, schoof = blocks.primitive, blocks.pair, blocks.schoof
MODULES = (
    "SchoofPointFieldLaws",
    "SchoofPointExceptionValues",
    "SchoofPointBranchRules",
    "SchoofPointDoubleWork",
    "SchoofPointEqualityWork",
    "SchoofPointAdditionWork",
    "SchoofPointPythonAdditionWork",
    "SchoofPointHostWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_point_branch_work.py",)
        + blocks.SOURCES
        + tuple(f"lean/{module}.lean" for module in MODULES)
    )
)
ZERO, ONE = ((), ()), ((1,), ())
INFINITY = (ZERO, ONE, ZERO)


class SplitValue(Exception):
    def __init__(self, value):
        self.value = value


class PointModel:
    """Generated arithmetic reports plus source-specific reached branch control."""

    def __init__(self, p, modulus, a, b, csharp):
        self.machine = primitive.Machine(p, modulus, (b, a, 0, 1), csharp)
        self.a = a
        plans = blocks.programs()
        self.code = {name: rows for name, (rows, _) in plans.items()}
        self.code["tail"] = self.code["distinct"][len(self.code["front"]) :]
        self.code["r"] = self.code["pythonR"][len(self.code["pythonH"]) :]
        self.code["y"] = self.code["sameY"][len(self.code["sameX"]) :]
        self.total = 0
        self.events = []
        self.queries = 0
        self.branches = Counter()

    def fee(self, operation, args):
        m = self.machine
        h, d, w = m.h, len(m.m) - 1, m.width
        if operation == "mul":
            return pair.unit_budget(h, d, w)
        if operation == "add":
            return 2 * pair.sum_budget(h, d, w) + 4
        if operation == "sub":
            return (
                2 * primitive.neg_budget(h, w)
                + 4
                + 2 * pair.sum_budget(h, d, w)
                + 4
                + 2
            )
        if operation == "scale":
            return (
                pair.unit_budget(h, d, w) + (abs(args[1]).bit_length() + h + 1) ** 2 + 6
            )
        assert operation == "coefficient"
        return pair.dispatch_budget(h, h, w, d, 2 * w) + w + 4

    def budget(self, name):
        return sum(
            self.fee(operation, args) + 2 for _, operation, *args in self.code[name]
        )

    def schedule(self, name, left, right, registers=None):
        m = self.machine
        registers = (
            dict(enumerate(left + right)) if registers is None else dict(registers)
        )
        for destination, operation, *args in self.code[name]:
            if operation == "coefficient":
                if m.csharp:
                    out, m.cache, work = pair.reduction(
                        m.p, m.m, (self.a,), m.cache, True
                    )
                    trace = [
                        event("C-input", (self.a,)),
                        event("C-value", out),
                        event("C-cache", m.cache),
                    ]
                    work += 5
                else:
                    out = pair.manual_power(m.p, m.m, m.cubic, ((self.a,), ()), 1)[0]
                    trace, work = [], 2
                value = out, ()
            elif operation == "mul":
                value, m.cache, m.f, trace, work = pair.pair_step(
                    m.p,
                    m.m,
                    m.cubic,
                    registers[args[0]],
                    registers[args[1]],
                    m.cache,
                    m.f,
                    m.csharp,
                    m.h,
                    m.width,
                )
            else:
                first = registers[args[0]]
                second = registers[args[1]] if operation in ("add", "sub") else ZERO
                scalar = args[1] if operation == "scale" else 0
                value = m.invoke(operation, first, second, scalar)
                trace, work = m.trace, m.work
            registers[destination] = value
            assert all(
                pair.normalize(m.p, cells) == tuple(cells)
                and len(cells) <= len(m.m) - 1
                for cells in value
            )
            self.events.extend(trace)
            self.total += work + 2
        assert len(m.cache) <= 2 * m.width
        return registers

    def ask(self, value, bind=True):
        m = self.machine
        result = m.invoke("query", value, ZERO, 0)
        self.total += m.work + int(bind)
        self.events.extend(m.trace)
        self.queries += 1
        if result is None:
            raise SplitValue(value)
        return result

    def literal(self, value):
        answer = value == ZERO
        self.events.append(event("L-zero", (int(answer),)))
        self.total += primitive.equality(value, ZERO) + 3
        return answer

    def finish(self, value, fee):
        self.total += fee
        return value

    def body(self, point):
        registers = self.schedule("double", point, point)
        self.total += 18
        return tuple(registers[i] for i in (23, 27, 29))

    def double(self, point):
        self.events.append(event("D-call", ()))
        if self.ask(point[2]):
            self.branches["double-z-zero"] += 1
            return self.finish(INFINITY, 16)
        if self.ask(point[1]):
            self.branches["double-y-zero"] += 1
            return self.finish(INFINITY, 16)
        if not self.machine.csharp and (
            self.literal(point[2]) or self.literal(point[1])
        ):
            self.branches["unreachable-double-literal"] += 1
            return self.finish(INFINITY, 16)
        self.branches["double-body"] += 1
        return self.body(point)

    def tail(self, left, right, registers):
        out = self.schedule("tail", left, right, registers)
        self.total += 18
        return tuple(out[i] for i in (26, 30, 32))

    def base_add(self, left, right):
        if self.literal(left[2]):
            return self.finish(right, 16)
        if self.literal(right[2]):
            return self.finish(left, 16)
        registers = self.schedule("front", left, right)
        self.total += 1
        if self.literal(registers[18]):
            self.branches["unreachable-base-h-zero"] += 1
            return (
                self.double(left)
                if self.literal(registers[19])
                else self.finish(INFINITY, 16)
            )
        self.branches["python-base-recomputed"] += 1
        return self.tail(left, right, registers)

    def add(self, left, right):
        self.events.append(event("A-call", ()))
        if self.ask(left[2]):
            self.branches["add-left-infinity"] += 1
            return self.finish(right, 16)
        if self.ask(right[2]):
            self.branches["add-right-infinity"] += 1
            return self.finish(left, 16)
        if self.machine.csharp:
            registers = self.schedule("front", left, right)
            self.total += 1
            h = registers[18]
        else:
            registers = self.schedule("pythonH", left, right)
            self.total += 1
            h = registers[14]
        if self.ask(h):
            self.branches["add-h-zero"] += 1
            if self.machine.csharp:
                r = registers[19]
            else:
                registers = self.schedule("r", left, right, registers)
                self.total += 1
                r = registers[19]
            if self.ask(r):
                self.branches["add-equal-double"] += 1
                return self.double(left)
            self.branches["add-vertical"] += 1
            return self.finish(INFINITY, 16)
        self.branches["add-distinct"] += 1
        if self.machine.csharp:
            return self.tail(left, right, registers)
        return self.base_add(left, right)

    def same(self, left, right):
        self.events.append(event("E-call", ()))
        left_zero = self.ask(left[2])
        right_zero = self.ask(right[2])
        if left_zero:
            self.branches["same-left-infinity"] += 1
            return self.finish(right_zero, 4)
        if right_zero:
            self.branches["same-right-infinity"] += 1
            return self.finish(False, 4)
        registers = self.schedule("sameX", left, right)
        self.total += 1
        if not self.ask(registers[14]):
            self.branches["same-x-false"] += 1
            return self.finish(False, 4)
        self.branches["same-reaches-y"] += 1
        registers = self.schedule("y", left, right, registers)
        self.total += 1
        return self.ask(registers[19], bind=False)

    def arithmetic_budget(self, kind):
        equality = primitive.equality_budget(self.machine.h, self.machine.width)
        double = self.budget("double") + 18 + 2 * equality + 6 + 2
        if kind == "double":
            return double, 2
        if kind == "same":
            return self.budget("sameX") + self.budget("y") + 5, 4
        assert kind == "add"
        tail = self.budget("tail") + 18
        if self.machine.csharp:
            return self.budget("front") + max(tail, double + 1) + 4, 6
        base = self.budget("front") + tail + 3 * equality + 10
        r = self.budget("r") + double + 2
        return self.budget("pythonH") + max(base, r) + 4, 6

    def invoke(self, kind, left, right):
        m = self.machine
        self.events = []
        self.total = self.queries = 0
        entries = len(m.units)
        potential_before = (
            pair.miss_budget(m.h, len(m.m) - 1, m.width) if m.f is None else 0
        )
        arithmetic, q = self.arithmetic_budget(kind)
        try:
            value = (
                getattr(self, kind)(left)
                if kind == "double"
                else getattr(self, kind)(left, right)
            )
            result = {"kind": "bool" if kind == "same" else "point", "value": value}
        except SplitValue as error:
            self.branches["split-" + kind] += 1
            result = {"kind": "split", "value": error.value}
        query_bound = (
            primitive.equality_budget(m.h, m.width)
            + (entries + q) * (primitive.equality_budget(m.h, m.width) + 1)
            + 1
            + primitive.norm_budget(m.h, len(m.m) - 1, m.width)
            + primitive.inverse_budget(m.h, len(m.m) - 1)
            + 2 * m.width
            + 4
            + 8
        )
        after = pair.miss_budget(m.h, len(m.m) - 1, m.width) if m.f is None else 0
        assert self.queries <= q and len(m.units) <= entries + self.queries
        assert len(m.units) == len(set(m.units))
        assert self.total + after <= arithmetic + q * query_bound + potential_before, (
            kind,
            self.total,
            arithmetic,
        )
        assert (
            not self.branches["unreachable-base-h-zero"]
            and not self.branches["unreachable-double-literal"]
        )
        return result


class PointObserve(primitive.PythonObserve):
    def _literal_zero(self, value):
        result = value == self.zero
        self.trace.append(event("L-zero", (int(result),)))
        return result

    def double(self, point):
        self.trace.append(event("D-call", ()))
        return super().double(point)

    def add_points(self, left, right):
        self.trace.append(event("A-call", ()))
        return super().add_points(left, right)

    def same_point(self, left, right):
        self.trace.append(event("E-call", ()))
        return super().same_point(left, right)


@contextmanager
def literal_observation():
    originals = {
        name: getattr(schoof._TorsionRing, name) for name in ("double", "add_points")
    }

    class Replace(ast.NodeTransformer):
        def visit_Compare(self, node):
            node = self.generic_visit(node)
            if (
                len(node.ops) == 1
                and isinstance(node.ops[0], ast.Eq)
                and isinstance(node.comparators[0], ast.Attribute)
                and node.comparators[0].attr == "zero"
                and isinstance(node.comparators[0].value, ast.Name)
                and node.comparators[0].value.id == "self"
            ):
                return ast.copy_location(
                    ast.Call(
                        ast.Attribute(
                            ast.Name("self", ast.Load()), "_literal_zero", ast.Load()
                        ),
                        [node.left],
                        [],
                    ),
                    node,
                )
            return node

    try:
        for name, method in originals.items():
            tree = ast.parse(textwrap.dedent(inspect.getsource(method)))
            tree = ast.fix_missing_locations(Replace().visit(copy.deepcopy(tree)))
            namespace = dict(method.__globals__)
            exec(compile(tree, inspect.getsourcefile(method), "exec"), namespace)
            setattr(schoof._TorsionRing, name, namespace[name])
        yield
    finally:
        for name, method in originals.items():
            setattr(schoof._TorsionRing, name, method)


def python_call(ring, kind, left, right):
    try:
        value = (
            ring.double(left)
            if kind == "double"
            else ring.same_point(left, right)
            if kind == "same"
            else ring.add_points(left, right)
        )
        return {"kind": "bool" if kind == "same" else "point", "value": value}
    except schoof._SplitTorsionComponent as error:
        return {"kind": "split", "value": error.value}


def native_harness(work):
    project, config, _ = primitive.native_harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    point = next(
        line for line in source.splitlines() if "record struct TorsionPoint(" in line
    )
    getter = source_slice(
        source, "    private TorsionElement CurveA =>", "    private BigInteger[]? _f;"
    )
    infinity = source_slice(
        source,
        "    internal TorsionPoint Infinity =>",
        "    internal TorsionPoint Double(",
    )
    methods = source_slice(
        source,
        "    internal TorsionPoint Double(",
        "    internal TorsionPoint ScalePoint(",
    )
    methods += source_slice(
        source, "    internal bool SamePoint(", "\n}\n\ninternal static class Schoof"
    )
    observed = re.sub(
        r"\b(Double|AddPoints|SamePoint|Add|Sub|Mul|Scale|IsZero)\(",
        lambda m: "Observed" + m[1] + "(",
        methods,
    )
    observed = observed.replace("CurveA", "ObservedCurveA")
    for name, tag in [
        ("ObservedDouble", "D-call"),
        ("ObservedAddPoints", "A-call"),
        ("ObservedSamePoint", "E-call"),
    ]:
        start = observed.index(" " + name + "(")
        opening = observed.index("{", start)
        observed = (
            observed[: opening + 1]
            + f'Observe.Put("{tag}",Array.Empty<BigInteger>());'
            + observed[opening + 1 :]
        )
    extra = r"""
private TorsionElement ObservedCurveA {get{Observe.Put("C-input",new[]{a});var r=Reduce([a]);Observe.Put("C-value",r);Observe.Put("C-cache",PlainCache);return new(r,[]);}}
internal object PointCall(string kind,TorsionPoint left,TorsionPoint right,bool observed)=>(kind,observed) switch{
("double",false)=>Double(left),("double",true)=>ObservedDouble(left),
("add",false)=>AddPoints(left,right),("add",true)=>ObservedAddPoints(left,right),
("same",false)=>SamePoint(left,right),("same",true)=>ObservedSamePoint(left,right),_=>throw new Exception(kind)};
"""
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = (
        code.replace(marker, getter + infinity + methods + observed + extra + marker)
        + "\n"
        + point
        + "\n"
    )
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
static object Call(NativeRing ring,string kind,TorsionPoint left,TorsionPoint right,bool observed){
 try{object value=ring.PointCall(kind,left,right,observed);return new{kind=kind=="same"?"bool":"point",value=value is bool flag?(object)flag:POut((TorsionPoint)value)};}
 catch(TorsionSplitRequired error){return new{kind="split",value=EOut(error.Value)};}
}
List<object> sessions=[];
foreach(var row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[2].GetString()!),b=BigInteger.Parse(row[3].GetString()!);
 NativeRing plain=new(p,V(row[1])),observed=new(p,V(row[1]));plain.Configure(a,b);observed.Configure(a,b);List<object> replies=[];
 foreach(var request in row[4].EnumerateArray()){
  string kind=request[0].GetString()!;var left=P(request[1]);var right=P(request[2]);
  var expected=Call(plain,kind,left,right,false);Observe.Events=[];var actual=Call(observed,kind,left,right,true);
  if(JsonSerializer.Serialize(expected)!=JsonSerializer.Serialize(actual)||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady||plain.UnitCount!=observed.UnitCount)throw new Exception("point instrumentation mismatch");
  replies.Add(new{result=actual,cache=observed.PlainCache.Select(v=>v.ToString()).ToArray(),ready=observed.ObservedReady,units=observed.UnitCount,events=Observe.Events});
 }
 sessions.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(sessions));
"""


def cases():
    rng = random.Random(0xB2A2)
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
        a, b = -(p << 6) + 7, (p << 5) + 11

        def reduced(values, p=p, modulus=modulus):
            return tuple(pair.reduction(p, modulus, values, (1,), False)[0])

        two = (reduced((2,)), ())
        nonunit = (reduced((-1, 1)), ())
        coordinate = (reduced((0, 1)), ())
        standard = (ONE, ONE, ONE)
        vertical = (ONE, two, ONE)
        other = (two, ONE, ONE)
        z_bad = (ONE, ONE, nonunit)
        y_bad = (ONE, nonunit, ONE)
        h_bad = (coordinate, ONE, ONE)
        r_bad = (ONE, coordinate, ONE)
        calls = [
            ("double", INFINITY, INFINITY),
            ("double", standard, INFINITY),
            ("double", (ONE, ZERO, ONE), INFINITY),
            ("double", z_bad, INFINITY),
            ("double", y_bad, INFINITY),
            ("add", INFINITY, standard),
            ("add", standard, INFINITY),
            ("add", standard, standard),
            ("add", y_bad, y_bad),
            ("add", (ONE, ZERO, ONE), (ONE, ZERO, ONE)),
            ("add", standard, vertical),
            ("add", standard, other),
            ("add", standard, h_bad),
            ("add", standard, r_bad),
            ("add", z_bad, standard),
            ("add", standard, z_bad),
            ("same", INFINITY, INFINITY),
            ("same", INFINITY, standard),
            ("same", standard, INFINITY),
            ("same", standard, standard),
            ("same", standard, other),
            ("same", standard, vertical),
            ("same", INFINITY, z_bad),
            ("same", z_bad, INFINITY),
            ("same", standard, h_bad),
            ("same", standard, r_bad),
        ]
        dense = (
            tuple(rng.randrange(p) for _ in range(degree)),
            tuple(rng.randrange(p) for _ in range(degree)),
        )
        dense = tuple(tuple(pair.normalize(p, cells)) for cells in dense)
        dense_point = (dense, ONE, ONE)
        calls += [
            ("double", dense_point, INFINITY),
            ("add", dense_point, dense_point),
            ("same", dense_point, dense_point),
        ]
        calls *= 2

        def encode_point(point):
            return [[list(map(str, cells)) for cells in value] for value in point]

        yield [
            str(p),
            list(map(str, modulus)),
            str(a),
            str(b),
            [
                [kind, encode_point(left), encode_point(right)]
                for kind, left, right in calls
            ],
        ]


def decode_result(result):
    if result["kind"] == "bool":
        return result
    result = dict(result)
    result["value"] = (
        blocks.point(result["value"])
        if result["kind"] == "point"
        else tuple(tuple(map(int, cells)) for cells in result["value"])
    )
    return result


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-point-branch-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = native_harness(work)
    rows = list(cases())
    matrix, replies = work / "cases.json", work / "replies.json"
    matrix.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/NewtonCacheWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    events = {"python": Counter(), "csharp": Counter()}
    branches = {name: Counter() for name in events}
    totals = Counter()
    results = {name: Counter() for name in events}
    operations = Counter()
    maximum_precision = Counter()
    preserved_second_zero_splits = 0
    nested_y_splits = 0
    for row, responses in zip(rows, native, strict=True):
        p, a, b = int(row[0]), int(row[2]), int(row[3])
        modulus = tuple(map(int, row[1]))
        plain = schoof._TorsionComponent(p, a, b, modulus)
        observed = PointObserve(p, a, b, modulus).observe()
        models = {
            name: PointModel(p, modulus, a, b, name == "csharp") for name in events
        }
        for request, response in zip(row[4], responses, strict=True):
            kind = request[0]
            left, right = blocks.point(request[1]), blocks.point(request[2])
            expected = python_call(plain, kind, left, right)
            observed.trace = []
            with literal_observation():
                actual = python_call(observed, kind, left, right)
            assert actual == expected, (kind, row[:4])
            assert decode_result(response["result"]) == expected, (
                kind,
                row[:4],
                "csharp",
            )
            operations[kind] += 1
            for language, model in models.items():
                result = model.invoke(kind, left, right)
                assert result == expected, (language, kind, row[:4])
                trace = observed.trace if language == "python" else response["events"]
                assert trace == model.events, (
                    language,
                    kind,
                    row[:4],
                    next(
                        (
                            i
                            for i, (x, y) in enumerate(
                                zip(trace, model.events, strict=False)
                            )
                            if x != y
                        ),
                        None,
                    ),
                )
                cache = (
                    observed.polys._reverse_inverse
                    if language == "python"
                    else tuple(map(int, response["cache"]))
                )
                assert tuple(model.machine.cache) == tuple(cache)
                if language == "python":
                    assert len(model.machine.units) == len(
                        observed._known_units.entries
                    )
                else:
                    assert response["units"] == len(model.machine.units) and response[
                        "ready"
                    ] == (model.machine.f is not None)
                events[language].update(e["kind"] for e in trace)
                totals[language] += model.total
                results[language][result["kind"]] += 1
                maximum_precision[language] = max(
                    maximum_precision[language], len(model.machine.cache)
                )
            if kind == "add" and left == right and expected["kind"] == "split":
                assert all(model.queries == 6 for model in models.values())
                nested_y_splits += 1
            if kind == "same" and left == INFINITY and expected["kind"] == "split":
                preserved_second_zero_splits += 1
        for language, model in models.items():
            branches[language].update(model.branches)
    assert preserved_second_zero_splits > 0 and nested_y_splits > 0
    assert all(value > 1 for value in maximum_precision.values())
    for counts in branches.values():
        for name in (
            "double-z-zero",
            "double-y-zero",
            "double-body",
            "add-equal-double",
            "add-vertical",
            "add-distinct",
            "same-left-infinity",
            "same-right-infinity",
            "same-x-false",
            "same-reaches-y",
            "split-double",
            "split-add",
            "split-same",
        ):
            assert counts[name] > 0, name
        assert (
            not counts["unreachable-base-h-zero"]
            and not counts["unreachable-double-literal"]
        )
    assert branches["python"]["python-base-recomputed"] > 0
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        sessionsPerLanguage=len(rows),
        callsPerLanguage=sum(operations.values()),
        operations=dict(operations),
        resultKinds={name: dict(value) for name, value in results.items()},
        branchCoverage={name: dict(value) for name, value in branches.items()},
        traceEventCounts={name: dict(value) for name, value in events.items()},
        projectedWork={name: str(value) for name, value in totals.items()},
        maximumCachePrecision=dict(maximum_precision),
        secondZeroQuerySplitsAfterInfinity=preserved_second_zero_splits,
        nestedDoubleYQuerySplits=nested_y_splits,
        sourceSha256=pins,
        nativeSourceSha256=native_hash,
        fullPointBranchCost=True,
        derivedArithmeticFieldLaws=True,
        failedCoordinatePreserved=True,
        pythonRepeatedBaseWorkCharged=True,
        completeProjectiveAttemptCost=False,
        fullSchoofCost=False,
        fullSEACost=False,
        scope="Deterministic complete double/add/equality only. Original/instrumented Python and isolated CSharp methods match independently generated arithmetic/control/cache reports, every reached query and literal test, outputs and exact split coordinates, all pair/polynomial operands/results/cache states, retained state on failure and complete elementary work. Fixtures cover infinity, zero y, equal and vertical addition, distinct points, each split position, false x/y comparisons, Python wrapper/base recomputation, dense Karatsuba/Newton paths and repeated retained sessions. Field laws at compatible roots and either ordinate sign are derived in Lean. Scalar/candidate loops and full prepared attempts remain later obligations. Native compiler/ABI/allocator/hash-table internals and wall time are outside the elementary model; no protocol or distribution claim.",
    )
    destination = ROOT / "docs/benchmarks/schoof-point-branch-work-checks.json"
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
