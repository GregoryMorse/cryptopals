"""Native pair primitives, checked norm-inverse attempts and unit-cache work."""

# Exact isolated C# source slices retain their original signatures.
# ruff: noqa: E501
from __future__ import annotations

import json
import random
import re
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from types import FunctionType

import check_schoof_euclid_work as euclid
import check_schoof_pair_power_work as pair
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import charge, source_slice

from Python.Set8 import schoof

MODULES = (
    "SchoofCanonicalNegationWork",
    "SchoofPairLinearWork",
    "SchoofPairScaleWork",
    "SchoofPairNormWork",
    "SchoofNormInverseWork",
    "SchoofPairPrimitiveMeaning",
    "SchoofUnitCacheLookupWork",
    "SchoofUnitCacheQueryWork",
    "SchoofUnitCacheInvariantWork",
    "SchoofUnitCacheMeaning",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_pair_primitive_work.py",)
        + pair.SOURCES
        + euclid.SOURCES
        + tuple(f"lean/{module}.lean" for module in MODULES)
    )
)


def comparison(left, right):
    return (
        2 * (sum(charge(x, 0) for x in left) + sum(charge(0, y) for y in right))
        + len(left)
        + len(right)
        + 1
    )


def equality(left, right):
    return comparison(left[0], right[0]) + comparison(left[1], right[1]) + 4


def equality_budget(h, width):
    return 2 * (2 * width * (2 * (h + 1) ** 2 + 1) + 1) + 4


def neg_budget(h, width):
    return width * ((h + 2) ** 2 + (2 * h + 1) ** 2 + 5) + 2 + width + 2


def norm_budget(h, degree, width):
    return (
        3 * pair.mul_budget(h, degree, width)
        + neg_budget(h, width)
        + pair.sum_budget(h, degree, width)
        + 14
    )


def inverse_budget(h, degree):
    mul, neg, add, div, _ = euclid.budgets(h, degree + 2)
    wide_mul, _, wide_add, wide_div, compare = euclid.budgets(h, 2 * (degree + 2) + 1)
    finish = (
        euclid.inverse_budget(h)
        + 3 * wide_mul
        + 2 * wide_div
        + wide_add
        + 2 * compare
        + 10
    )
    return degree * (div + mul + neg + add + 8) + finish + 4


class Machine:
    """Independent generated arithmetic and immutable linear unit cache."""

    def __init__(self, p, modulus, cubic, csharp):
        self.p, self.m, self.cubic, self.csharp = p, modulus, cubic, csharp
        self.h = max(p.bit_length(), *(abs(v).bit_length() for v in cubic))
        self.width = max(4, len(modulus) - 1)
        self.cache = (1,)
        self.f = None if csharp else pair.reduction(p, modulus, cubic, (1,), False)[0]
        self.units, self.trace, self.counts = [], [], Counter()
        self.work = 0

    def mul(self, left, right):
        out, self.cache, _, work = pair.multiply_model(
            self.p, self.m, left, right, self.cache, self.csharp, self.h, self.width
        )
        self.work += work
        self.trace.extend(
            [
                event("M-left", left),
                event("M-right", right),
                event("M-value", out),
                event("M-cache", self.cache),
            ]
        )
        self.counts["polynomialProducts"] += 1
        return out

    def add(self, left, right):
        cells = [
            (left[i] if i < len(left) else 0, right[i] if i < len(right) else 0)
            for i in range(max(len(left), len(right)))
        ]
        raw = tuple(a + b for a, b in cells)
        prep = sum(charge(a, b) + 5 for a, b in cells) + 1
        if self.csharp:
            prep += euclid.norm_cost(self.p, raw) + euclid.trim_checks(
                tuple(v % self.p for v in raw)
            )
        source = pair.normalize(self.p, raw) if self.csharp else raw
        out, self.cache, work = pair.reduction(
            self.p, self.m, source, self.cache, self.csharp
        )
        self.work += prep + work + 2
        self.trace.extend(
            [
                event("A-left", left),
                event("A-right", right),
                event("A-value", out),
                event("A-cache", self.cache),
            ]
        )
        self.counts["polynomialSums"] += 1
        return out

    def neg(self, value):
        mapped = tuple(-v % self.p for v in value)
        out = pair.normalize(self.p, mapped) if self.csharp else mapped
        work = sum(charge(-1, v) + charge(-v, self.p) + 4 for v in value)
        if self.csharp:
            work += euclid.trim_checks(mapped) + 1
        self.work += work + len(value) + 2
        self.trace.extend([event("N-left", value), event("N-value", out)])
        self.counts["polynomialNegations"] += 1
        return out

    def load(self):
        self.trace.append(event("f-miss", (int(self.f is None),)))
        if self.f is None:
            self.f, self.cache, work = pair.reduction(
                self.p, self.m, self.cubic, self.cache, self.csharp
            )
            self.work += work + len(self.cubic) + 3
            self.counts["cubicFills"] += 1
        else:
            self.work += 2
        self.trace.append(event("f-value", self.f))
        return self.f

    def norm(self, value):
        cc = self.mul(value[0], value[0])
        yy = self.mul(value[1], value[1])
        f = self.load()
        scaled = self.mul(yy, f)
        result = self.add(cc, self.neg(scaled))
        self.work += 12
        self.counts["norms"] += 1
        return result

    def invert(self, value):
        self.trace.append(event("I-input", value))
        recorder = euclid.Recorder(self.p, self.m, value, False, True, not self.csharp)
        result = euclid.reference(recorder, self.m, value)
        recorder.done(result is not None)
        self.work += recorder.cost
        assert recorder.cost <= inverse_budget(self.h, len(self.m) - 1)
        if result is None:
            self.trace.append(event("I-reject", (1,)))
            self.counts["inverseFailures"] += 1
        else:
            self.trace.append(event("I-value", result))
            self.counts["inverseSuccesses"] += 1
        self.counts["inverseRows"] += len(recorder.states) - 1
        return result

    def query(self, value):
        zero = value == ((), ())
        self.trace.append(event("Q-zero", (int(zero),)))
        self.work += equality(value, ((), ()))
        if zero:
            self.work += 4
            self.counts["zeroQueries"] += 1
            return True
        hit, lookup = False, 1
        for prior in self.units:
            lookup += equality(value, prior) + 1
            if value == prior:
                hit = True
                break
        self.work += lookup
        self.trace.append(event("Q-hit", (int(hit), len(self.units))))
        if hit:
            self.work += 4
            self.counts["cacheHits"] += 1
            return False
        self.counts["cacheMisses"] += 1
        inverse = self.invert(self.norm(value))
        self.work += 8
        if inverse is None:
            return None
        assert value not in self.units
        self.units.insert(0, tuple(tuple(v) for v in value))
        self.work += len(value[0]) + len(value[1]) + 4
        self.trace.append(event("Q-insert", (len(self.units),)))
        return False

    def invoke(self, kind, left, right, scalar):
        self.trace, self.work = [], 0
        before = (
            pair.miss_budget(self.h, len(self.m) - 1, self.width)
            if self.f is None
            else 0
        )
        count = len(self.units)
        if kind == "add":
            result = self.add(left[0], right[0]), self.add(left[1], right[1])
            self.work += 4
            bound = 2 * pair.sum_budget(self.h, len(self.m) - 1, self.width) + 4
        elif kind == "neg":
            result = self.neg(left[0]), self.neg(left[1])
            self.work += 4
            bound = 2 * neg_budget(self.h, self.width) + 4
        elif kind == "sub":
            negative = self.neg(right[0]), self.neg(right[1])
            self.work += 4
            result = self.add(left[0], negative[0]), self.add(left[1], negative[1])
            self.work += 6
            bound = (
                2 * neg_budget(self.h, self.width)
                + 4
                + 2 * pair.sum_budget(self.h, len(self.m) - 1, self.width)
                + 4
                + 2
            )
        elif kind == "scale":
            self.trace.extend(
                [event("S-input", (scalar,)), event("S-value", (scalar % self.p,))]
            )
            result, self.cache, self.f, events, work = pair.pair_step(
                self.p,
                self.m,
                self.cubic,
                left,
                ((scalar % self.p,), ()),
                self.cache,
                self.f,
                self.csharp,
                self.h,
                self.width,
            )
            self.trace.extend(events)
            self.work += work + charge(scalar, self.p) + 6
            bound = (
                pair.unit_budget(self.h, len(self.m) - 1, self.width)
                + (abs(scalar).bit_length() + self.h + 1) ** 2
                + 6
            )
            self.counts["scalarCalls"] += 1
        elif kind == "norm":
            result = self.norm(left), ()
            bound = norm_budget(self.h, len(self.m) - 1, self.width)
        elif kind == "query":
            result = self.query(left)
            bound = (
                equality_budget(self.h, self.width)
                + count * (equality_budget(self.h, self.width) + 1)
                + 1
                + norm_budget(self.h, len(self.m) - 1, self.width)
                + inverse_budget(self.h, len(self.m) - 1)
                + 2 * self.width
                + 4
                + 8
            )
        else:
            raise AssertionError(kind)
        after = (
            pair.miss_budget(self.h, len(self.m) - 1, self.width)
            if self.f is None
            else 0
        )
        assert self.work + after <= bound + before, (kind, self.work, bound)
        assert len(self.units) <= count + 1 and len(self.units) == len(set(self.units))
        assert len(self.cache) <= 2 * self.width
        return result


class Units:
    def __init__(self, owner):
        self.owner, self.entries = owner, []

    def __contains__(self, value):
        result = value in self.entries
        self.owner.trace.append(event("Q-hit", (int(result), len(self.entries))))
        return result

    def add(self, value):
        assert value not in self.entries
        self.entries.insert(0, tuple(tuple(v) for v in value))
        self.owner.trace.append(event("Q-insert", (len(self.entries),)))


class PythonObserve(pair.PairObserve, schoof._TorsionComponent):
    def observe(self):
        self.trace = []
        self._known_units = Units(self)
        for method, kind in (("mul", "M"), ("add", "A"), ("neg", "N")):
            body = getattr(self.polys, method)

            def call(*args, _body=body, _kind=kind):
                result = _body(*args)
                self.trace.append(event(_kind + "-left", args[0]))
                if _kind != "N":
                    self.trace.append(event(_kind + "-right", args[1]))
                self.trace.append(event(_kind + "-value", result))
                if _kind != "N":
                    self.trace.append(
                        event(_kind + "-cache", self.polys._reverse_inverse)
                    )
                return result

            setattr(self.polys, method, call)
        body = schoof._TorsionComponent._is_zero
        namespace = dict(body.__globals__)

        def invert(value, modulus, p):
            self.trace.append(event("I-input", value))
            try:
                result = schoof._polynomial_inverse_mod(value, modulus, p)
            except ZeroDivisionError:
                self.trace.append(event("I-reject", (1,)))
                raise
            self.trace.append(event("I-value", result))
            return result

        namespace["_polynomial_inverse_mod"] = invert
        self.query_body = FunctionType(body.__code__, namespace)
        return self

    def _is_zero(self, value):
        self.trace.append(event("Q-zero", (int(value == self.zero),)))
        return self.query_body(self, value)

    def scale(self, value, scalar):
        self.trace.extend(
            [
                event("S-input", (scalar,)),
                event("S-value", (scalar % self.polys.prime,)),
            ]
        )
        return super().scale(value, scalar)


def native_harness(work):
    project, config, _ = pair.harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    polynomial_tail = source_slice(
        source,
        "    internal (BigInteger[] Quotient, BigInteger[] Remainder) Div(",
        "    internal BigInteger[] PowerMod(",
    )
    marker = "}\ninternal sealed class NativeRing"
    assert code.count(marker) == 1
    code = code.replace(marker, polynomial_tail + marker)
    number = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    inverse = source_slice(
        number,
        "    public static BigInteger Inverse(",
        "    public static BigInteger GcdManual(",
    )
    marker = "internal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(marker, marker + "\n" + inverse)
    compare = source_slice(
        source,
        "    private sealed class ElementComparer",
        "    private readonly PolynomialField _polys =",
    )
    same = source_slice(
        source,
        "    private static bool SamePoly(",
        "    internal TorsionElement Project(",
    )
    linear = source_slice(
        source, "    internal TorsionElement Add(", "    internal TorsionElement Mul("
    )
    scale = source_slice(
        source,
        "    internal TorsionElement Scale(",
        "    internal TorsionElement Power(",
    )
    norm = source_slice(
        source, "    private BigInteger[] Norm(", "    private bool IsZero("
    )
    query = source_slice(
        source, "    private bool IsZero(", "    internal TorsionRing[] Split("
    )
    observed_linear = re.sub(
        r"\b(Add|Neg|Sub)\(", lambda m: "Observed" + m[1] + "(", linear
    )
    observed_linear = observed_linear.replace("PAdd(", "ObservedPAdd(").replace(
        "_polys.ObservedNeg(", "ObservedPolynomialNeg("
    )
    observed_scale = (
        scale.replace(" Scale(", " ObservedScale(")
        .replace("Mul(", "ObservedMul(")
        .replace("_polys.Mod(", "ObservedScalarMod(")
    )
    observed_norm = (
        norm.replace(" Norm(", " ObservedNorm(")
        .replace("PAdd(", "ObservedPAdd(")
        .replace("PMul(", "ObservedPMul(")
        .replace(", F)", ", ObservedF)")
        .replace("_polys.Neg(", "ObservedPolynomialNeg(")
    )
    observed_query = (
        query.replace(" IsZero(", " ObservedIsZero(")
        .replace("Same(value, Zero)", "ObservedZero(value)")
        .replace("_knownUnits.Contains(value)", "ObservedContains(value)")
        .replace(
            "_polys.InverseMod(Norm(value), _modulus)",
            "ObservedNormInverse(ObservedNorm(value))",
        )
    )
    insertion = "_knownUnits.Add(new([.. value.Constant], [.. value.TimesY]));"
    assert observed_query.count(insertion) == 1
    observed_query = observed_query.replace(
        insertion,
        insertion + ' Observe.Put("Q-insert",new BigInteger[]{_knownUnits.Count});',
    )
    extra = r"""
internal TorsionElement Zero=>new([],[]);
internal int UnitCount=>_knownUnits.Count;
internal bool Query(TorsionElement value)=>IsZero(value);
internal bool ObservedQuery(TorsionElement value)=>ObservedIsZero(value);
private bool ObservedZero(TorsionElement v){bool r=Same(v,Zero);Observe.Put("Q-zero",new BigInteger[]{r?1:0});return r;}
private bool ObservedContains(TorsionElement v){bool r=_knownUnits.Contains(v);Observe.Put("Q-hit",new BigInteger[]{r?1:0,_knownUnits.Count});return r;}
private BigInteger ObservedScalarMod(BigInteger value){var r=_polys.Mod(value);Observe.Put("S-input",new[]{value});Observe.Put("S-value",new[]{r});return r;}
private BigInteger[] ObservedPolynomialNeg(BigInteger[] value){var r=_polys.Neg(value);Observe.Put("N-left",value);Observe.Put("N-value",r);return r;}
private BigInteger[] ObservedNormInverse(BigInteger[] value){Observe.Put("I-input",value);try{var r=_polys.InverseMod(value,_modulus);Observe.Put("I-value",r);return r;}catch(DivideByZeroException){Observe.Put("I-reject",new BigInteger[]{1});throw;}}
internal bool SnapshotCheck(){BigInteger[] cells=[1];if(Query(new(cells,[])))throw new Exception("one is zero");cells[0]=0;return _knownUnits.Contains(new(new BigInteger[]{1},[]));}
internal BigInteger[] PlainNorm(TorsionElement value)=>Norm(value);
internal BigInteger[] TraceNorm(TorsionElement value)=>ObservedNorm(value);
"""
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(
        marker,
        compare
        + same
        + linear
        + scale
        + norm
        + query
        + observed_linear
        + observed_scale
        + observed_norm
        + observed_query
        + extra
        + marker,
    )
    code += "\ninternal sealed class TorsionSplitRequired(TorsionElement value):Exception{internal TorsionElement Value=>value;}\n"
    path.write_text(code, encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    return project, config, sha256(code.encode()).hexdigest()


PROGRAM = r"""
using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
static BigInteger[] V(JsonElement x)=>x.EnumerateArray().Select(v=>BigInteger.Parse(v.GetString()!)).ToArray();
static bool Same(TorsionElement a,TorsionElement b)=>a.Constant.SequenceEqual(b.Constant)&&a.TimesY.SequenceEqual(b.TimesY);
List<object> sessions=[];
foreach(var row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[2].GetString()!),b=BigInteger.Parse(row[3].GetString()!);
 BigInteger[] m=V(row[1]);NativeRing plain=new(p,m),observed=new(p,m),snapshot=new(p,m);
 plain.Configure(a,b);observed.Configure(a,b);snapshot.Configure(a,b);
 if(!snapshot.SnapshotCheck())throw new Exception("unit cache aliased caller arrays");
 List<object> replies=[];
 foreach(var request in row[4].EnumerateArray()){
  string kind=request[0].GetString()!;TorsionElement l=new(V(request[1]),V(request[2])),r=new(V(request[3]),V(request[4]));
  BigInteger scalar=BigInteger.Parse(request[5].GetString()!);
  TorsionElement expected=new([],[]),actual=new([],[]);bool? e=null,o=null;
  if(kind=="query"){try{e=plain.Query(l);}catch(TorsionSplitRequired ex){if(!Same(ex.Value,l))throw;}}
  else expected=kind switch{"add"=>plain.Add(l,r),"neg"=>plain.Neg(l),"sub"=>plain.Sub(l,r),"scale"=>plain.Scale(l,scalar),"norm"=>new(plain.PlainNorm(l),[]),_=>throw new Exception(kind)};
  Observe.Events=[];
  if(kind=="query"){try{o=observed.ObservedQuery(l);}catch(TorsionSplitRequired ex){if(!Same(ex.Value,l))throw;}}
  else actual=kind switch{"add"=>observed.ObservedAdd(l,r),"neg"=>observed.ObservedNeg(l),"sub"=>observed.ObservedSub(l,r),"scale"=>observed.ObservedScale(l,scalar),"norm"=>new(observed.TraceNorm(l),[]),_=>throw new Exception(kind)};
  if(e!=o||!Same(expected,actual)||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady||plain.UnitCount!=observed.UnitCount)throw new Exception("instrumentation mismatch");
  replies.Add(new{zero=o,constant=actual.Constant.Select(v=>v.ToString()).ToArray(),linear=actual.TimesY.Select(v=>v.ToString()).ToArray(),cache=observed.PlainCache.Select(v=>v.ToString()).ToArray(),ready=observed.ObservedReady,units=observed.UnitCount,events=Observe.Events});
 }
 sessions.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(sessions));
"""


def requests(p, degree, rng, scalar_first):
    def vector():
        return tuple(
            pair.normalize(p, [rng.randrange(p) for _ in range(min(degree, 4))])
        )

    left, right = (vector(), vector()), (vector(), vector())
    one, zero = ((1,), ()), ((), ())
    nonunit = ((p - 1, 1), ())
    base = [
        ("query", zero, zero, 0),
        ("query", one, zero, 0),
        ("query", one, zero, 0),
        ("query", nonunit, zero, 0),
        ("query", nonunit, zero, 0),
        ("add", left, right, 0),
        ("neg", left, zero, 0),
        ("sub", left, right, 0),
        ("scale", left, zero, 0),
        ("scale", left, zero, -7),
        ("scale", left, zero, 2**130 + 3),
        ("norm", zero, zero, 0),
        ("norm", left, zero, 0),
        ("query", left, zero, 0),
        ("query", left, zero, 0),
        ("query", ((), (1,)), zero, 0),
        ("query", ((), (1,)), zero, 0),
        ("query", zero, zero, 0),
    ]
    if scalar_first:
        base.insert(1, base.pop(8))
    return [
        [
            kind,
            list(map(str, left_value[0])),
            list(map(str, left_value[1])),
            list(map(str, right_value[0])),
            list(map(str, right_value[1])),
            str(scalar),
        ]
        for kind, left_value, right_value, scalar in base
    ]


def cases():
    rng = random.Random(0xA6D2A)
    for p, degree in (
        (2, 1),
        (3, 3),
        (5, 2),
        (17, 7),
        (257, 95),
        (257, 96),
        (257, 97),
        (2**127 - 1, 7),
    ):
        modulus = [p - 1] + [0] * (degree - 1) + [1]
        for index, (a, b) in enumerate(((1, 2), (-(2**130) - 7, 2**132 + 3))):
            yield [
                str(p),
                list(map(str, modulus)),
                str(a),
                str(b),
                requests(p, degree, rng, index == 1),
            ]


def python_call(ring, kind, left, right, scalar):
    try:
        if kind == "query":
            return ring._is_zero(left)
        if kind == "norm":
            return ring._norm(left), ()
        if kind == "scale":
            return ring.scale(left, scalar)
        return (
            getattr(ring, kind)(left, right)
            if kind in ("add", "sub")
            else ring.neg(left)
        )
    except schoof._SplitTorsionComponent as exc:
        assert kind == "query" and exc.value == left
        return None


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-pair-primitive-work"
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
    operations, counts = Counter(), {"python": Counter(), "csharp": Counter()}
    projected = {"python": 0, "csharp": 0}
    query_checks = primitive_checks = 0
    lazy_fills = Counter()
    for row, responses in zip(rows, native, strict=True):
        p, a, b = int(row[0]), int(row[2]), int(row[3])
        modulus = tuple(map(int, row[1]))
        cubic = (b, a, 0, 1)
        machines = {
            name: Machine(p, modulus, cubic, name == "csharp") for name in projected
        }
        plain = schoof._TorsionComponent(p, a, b, modulus)
        observed = PythonObserve(p, a, b, modulus).observe()
        for request, response in zip(row[4], responses, strict=True):
            kind = request[0]
            left = tuple(map(int, request[1])), tuple(map(int, request[2]))
            right = tuple(map(int, request[3])), tuple(map(int, request[4]))
            scalar = int(request[5])
            operations[kind] += 1
            expected = python_call(plain, kind, left, right, scalar)
            observed.trace = []
            actual = python_call(observed, kind, left, right, scalar)
            assert actual == expected, (row[:4], request)
            for name, machine in machines.items():
                calculated = machine.invoke(kind, left, right, scalar)
                if kind == "query":
                    assert calculated == expected == response["zero"]
                else:
                    native_result = (
                        tuple(map(int, response["constant"])),
                        tuple(map(int, response["linear"])),
                    )
                    assert calculated == expected == native_result
                    for vector in calculated:
                        assert tuple(pair.normalize(p, vector)) == tuple(vector)
                trace = observed.trace if name == "python" else response["events"]
                assert trace == machine.trace, (
                    name,
                    row[:4],
                    request,
                    trace[:8],
                    machine.trace[:8],
                )
                cache = (
                    observed.polys._reverse_inverse
                    if name == "python"
                    else tuple(map(int, response["cache"]))
                )
                assert tuple(cache) == tuple(machine.cache)
                if name == "python":
                    assert len(observed._known_units.entries) == len(machine.units)
                else:
                    assert response["ready"] == (machine.f is not None)
                    assert response["units"] == len(machine.units)
                projected[name] += machine.work
                counts[name].update(e["kind"] for e in trace)
                lazy_fills[name] += sum(
                    e["kind"] == "f-miss" and e["values"] == ["1"] for e in trace
                )
            if kind == "query":
                query_checks += 1
            else:
                primitive_checks += 1
    for trace_counts in counts.values():
        norm_calls = operations["norm"] + trace_counts["I-input"]
        assert trace_counts["M-value"] == 5 * operations["scale"] + 3 * norm_calls
        assert (
            trace_counts["A-value"]
            == 2 * (operations["add"] + operations["sub"] + operations["scale"])
            + norm_calls
        )
        assert (
            trace_counts["N-value"]
            == 2 * (operations["neg"] + operations["sub"]) + norm_calls
        )
        assert trace_counts["f-value"] == operations["scale"] + norm_calls
    assert lazy_fills["csharp"] == len(rows) and lazy_fills["python"] == 0
    assert operations["query"] and operations["scale"]
    assert counts["csharp"]["I-reject"] and counts["python"]["I-reject"]
    assert counts["csharp"]["Q-insert"] and counts["python"]["Q-insert"]
    assert counts["csharp"]["I-input"] < counts["csharp"]["Q-hit"]
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == value
        for name, value in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        sessionsPerLanguage=len(rows),
        callsPerLanguage=query_checks + primitive_checks,
        primitiveCallsPerLanguage=primitive_checks,
        queryCallsPerLanguage=query_checks,
        operations=dict(operations),
        coldCubicFills=dict(lazy_fills),
        cacheHitsPerLanguage=counts["csharp"]["Q-hit"] - counts["csharp"]["I-input"],
        inverseFailuresPerLanguage=counts["csharp"]["I-reject"],
        unitInsertionsPerLanguage=counts["csharp"]["Q-insert"],
        literalPrimitiveCountsVerified=True,
        traceEventCounts={name: dict(value) for name, value in counts.items()},
        projectedWork={name: str(value) for name, value in projected.items()},
        maximumFieldBits=127,
        maximumSignedInputBits=133,
        maximumScalarBits=131,
        maximumDegree=97,
        snapshotMutationChecks=len(rows),
        nativeSourceSha256=native_hash,
        sourceSha256=pins,
        completePairPrimitiveAndZeroQueryCost=True,
        fullSchoofCost=False,
        fullSEACost=False,
        scope="Deterministic quadratic-pair add/negate/subtract/full-product scale/norm and zero-unit query primitives. Exact original/instrumented Python and isolated C# bodies agree with independently generated arithmetic/cache reports, including failed inverse attempts, structural comparison envelopes, unique retained unit entries, copied C# snapshots, cubic first fills and both degree-96 reduction policies. Full traces of polynomial primitive inputs/outputs/cache states and inverse inputs/results/rejections agree; inner inverse arithmetic uses the previously proved and independently checked generated Euclid model. A manual linear cache reference is checked against native membership behavior; native hash-table/compiler/ABI/allocator internals and wall time are outside the cost model. No protocol or cryptographic recovery/distribution claim. Projective attempts, full retries/counter/controllers and parameter bounds remain open.",
    )
    destination = ROOT / "docs/benchmarks/schoof-pair-primitive-work-checks.json"
    destination.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({k: v for k, v in receipt.items() if k != "sourceSha256"}))


if __name__ == "__main__":
    entrypoint(main)
