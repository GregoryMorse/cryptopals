"""Exact native quadratic-pair powers, lazy cubic reads and bit-work bounds."""

# Exact source slices in the offline C# harness retain their original formatting.
# ruff: noqa: E501
from __future__ import annotations

import json
import random
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_cached_power_work import (
    SOURCES as CACHED_SOURCES,
)
from check_schoof_cached_power_work import (
    bit_budget,
    bit_cost,
    dispatch_budget,
    mul_budget,
    multiply_model,
    school_model,
)
from check_schoof_euclid_work import norm_cost, trim_checks
from check_schoof_fast_reducer_work import fast_model, normalize
from check_schoof_fast_reducer_work import harness as fast_harness
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import charge, source_slice

from Python.Set8.schoof import _TorsionRing

MODULES = (
    "SchoofModularSumWork",
    "SchoofCubicCacheWork",
    "SchoofBinaryPotentialWork",
    "SchoofPairProductWork",
    "SchoofPairPowerWork",
    "SchoofPairPowerMeaning",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_pair_power_work.py",)
        + CACHED_SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def reduction(p, m, values, cache, csharp):
    if len(m) - 1 >= 96:
        out, cache, _, work = fast_model(p, m, values, cache, csharp)
        return out, cache, work + 1
    out, work = school_model(p, m, values, csharp)
    return out, cache, work + len(values) + len(m) - 1 + 4


def sum_budget(h, d, width):
    return (
        width * ((2 * h + 1) ** 2 + (2 * h + 2) ** 2 + 8)
        + 3
        + dispatch_budget(h, h + 1, width, d, 2 * width)
        + 2
    )


def miss_budget(h, d, width):
    return dispatch_budget(h, h, width, d, 2 * width) + width + 3


def unit_budget(h, d, width):
    return 5 * mul_budget(h, d, width) + 2 * sum_budget(h, d, width) + 12


def pair_events(kind, value):
    return [event(kind + "-constant", value[0]), event(kind + "-linear", value[1])]


def pair_step(p, m, cubic, left, right, cache, f, csharp, h, width):
    trace = pair_events("pair-left", left) + pair_events("pair-right", right)
    before = miss_budget(h, len(m) - 1, width) if f is None else 0
    work = 10

    def mul(x, y):
        nonlocal cache, work
        out, cache, _, cost = multiply_model(p, m, x, y, cache, csharp, h, width)
        trace.extend(
            [
                event("M-left", x),
                event("M-right", y),
                event("M-value", out),
                event("M-cache", cache),
            ]
        )
        work += cost
        return out

    def add(x, y):
        nonlocal cache, work
        n = max(len(x), len(y))
        cells = [
            ((x[i] if i < len(x) else 0), (y[i] if i < len(y) else 0)) for i in range(n)
        ]
        raw = tuple(a + b for a, b in cells)
        prep = sum(charge(a, b) + 5 for a, b in cells) + 1
        if csharp:
            prep += norm_cost(p, raw) + trim_checks(tuple(v % p for v in raw))
        source = normalize(p, raw) if csharp else raw
        out, cache, cost = reduction(p, m, source, cache, csharp)
        cost += prep + 2
        assert cost <= sum_budget(h, len(m) - 1, width)
        trace.extend(
            [
                event("A-left", x),
                event("A-right", y),
                event("A-value", out),
                event("A-cache", cache),
            ]
        )
        work += cost
        return out

    ll = mul(left[0], right[0])
    yy = mul(left[1], right[1])
    trace.append(event("f-miss", (int(f is None),)))
    if f is None:
        f, cache, cost = reduction(p, m, cubic, cache, csharp)
        work += cost + len(cubic) + 3
    else:
        work += 2
    trace.append(event("f-value", f))
    scaled = mul(yy, f)
    constant = add(ll, scaled)
    cross1 = mul(left[0], right[1])
    cross2 = mul(left[1], right[0])
    linear = add(cross1, cross2)
    result = (constant, linear)
    trace.extend(pair_events("pair-value", result))
    assert work <= unit_budget(h, len(m) - 1, width) + before
    return result, cache, f, trace, work


def power_model(p, m, cubic, value, e, cache, f, csharp, h, width):
    original = e
    acc = ((1,), ())
    trace = []
    work = 1
    calls = 0
    before = miss_budget(h, len(m) - 1, width) if f is None else 0
    while e:
        work += bit_cost(e)
        if e & 1:
            acc, cache, f, more, cost = pair_step(
                p, m, cubic, acc, value, cache, f, csharp, h, width
            )
            trace += more
            work += cost
            calls += 1
        value, cache, f, more, cost = pair_step(
            p, m, cubic, value, value, cache, f, csharp, h, width
        )
        trace += more
        work += cost
        calls += 1
        e >>= 1
    work += charge(original, 0) + 2
    remaining = miss_budget(h, len(m) - 1, width) if f is None else 0
    assert calls == original.bit_length() + original.bit_count()
    bound = (
        original.bit_length()
        * (2 * unit_budget(h, len(m) - 1, width) + bit_budget(original.bit_length()))
        + (original.bit_length() + 1) ** 2
        + 3
    )
    assert work + remaining <= bound + before
    return acc, cache, f, trace, work, calls


class PolyObserve:
    def __init__(self, polys, trace):
        self.polys, self.trace = polys, trace

    def operation(self, kind, left, right):
        out = (self.polys.mul if kind == "M" else self.polys.add)(left, right)
        self.trace.extend(
            [
                event(kind + "-left", left),
                event(kind + "-right", right),
                event(kind + "-value", out),
                event(kind + "-cache", self.polys._reverse_inverse),
            ]
        )
        return out

    def mul(self, left, right):
        return self.operation("M", left, right)

    def add(self, left, right):
        return self.operation("A", left, right)


class PairObserve(_TorsionRing):
    @property
    def f(self):
        self.trace.extend([event("f-miss", (0,)), event("f-value", self._stored_f)])
        return self._stored_f

    @f.setter
    def f(self, value):
        self._stored_f = value

    def mul(self, left, right):
        self.trace.extend(
            pair_events("pair-left", left) + pair_events("pair-right", right)
        )
        out = super().mul(left, right)
        self.trace.extend(pair_events("pair-value", out))
        return out


def manual_power(p, m, cubic, value, e):
    def reduce(values):
        values = list(normalize(p, values))
        while len(values) >= len(m):
            lead = values[-1]
            offset = len(values) - len(m)
            for i, x in enumerate(m):
                values[offset + i] = (values[offset + i] - lead * x) % p
            while values and values[-1] == 0:
                values.pop()
        return tuple(values)

    def mul(x, y):
        if not x or not y:
            return ()
        raw = [0] * (len(x) + len(y) - 1)
        for i, a in enumerate(x):
            for j, b in enumerate(y):
                raw[i + j] += a * b
        return reduce(raw)

    def add(x, y):
        return reduce(
            tuple(
                (x[i] if i < len(x) else 0) + (y[i] if i < len(y) else 0)
                for i in range(max(len(x), len(y)))
            )
        )

    def pair(x, y):
        return (
            add(mul(x[0], y[0]), mul(mul(x[1], y[1]), reduce(cubic))),
            add(mul(x[0], y[1]), mul(x[1], y[0])),
        )

    acc = ((1,), ())
    while e:
        if e & 1:
            acc = pair(acc, value)
        value = pair(value, value)
        e >>= 1
    return acc


def harness(work):
    project, config, _ = fast_harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    addmul = source_slice(
        source, "    private BigInteger[] PAdd(", "    internal TorsionElement Zero"
    )
    mul = source_slice(
        source, "    internal TorsionElement Mul(", "    internal TorsionElement Scale("
    )
    power = source_slice(
        source, "    internal TorsionElement Power(", "    private BigInteger[] PPower("
    )
    f = source_slice(
        source, "    private BigInteger[]? _f;", "    internal void VerifySquarefree("
    )
    one = source_slice(
        source, "    internal TorsionElement One =>", "    internal TorsionElement X =>"
    )
    observed_mul = (
        mul.replace("TorsionElement Mul(", "TorsionElement ObservedMul(", 1)
        .replace("PAdd(", "ObservedPAdd(")
        .replace("PMul(", "ObservedPMul(")
        .replace(", F)", ", ObservedF)")
    )
    assert observed_mul.count("ObservedF") == 1
    observed_mul = observed_mul.replace(
        "=> new(",
        '{PutPair("pair-left",left);PutPair("pair-right",right);TorsionElement output = new(',
        1,
    )
    observed_mul = observed_mul.rstrip()
    assert observed_mul.endswith(";")
    observed_mul += 'PutPair("pair-value",output);return output;}\n'
    observed_power = power.replace(
        "TorsionElement Power(", "TorsionElement ObservedPower(", 1
    ).replace("Mul(", "ObservedMul(")
    additions = (
        """private BigInteger a,b;
internal void Configure(BigInteger aValue,BigInteger bValue){a=aValue;b=bValue;}
private BigInteger[]? _observedF;
internal bool PlainReady=>_f is not null;
internal bool ObservedReady=>_observedF is not null;
private static void PutPair(string name,TorsionElement v){Observe.Put(name+"-constant",v.Constant);Observe.Put(name+"-linear",v.TimesY);}
private BigInteger[] ObservedF {get {Observe.Put("f-miss",new BigInteger[]{_observedF is null?1:0});BigInteger[] value=_observedF??=Reduce([b,a,0,1]);Observe.Put("f-value",value);return value;}}
private BigInteger[] ObservedPMul(BigInteger[] l,BigInteger[] r){Observe.Put("M-left",l);Observe.Put("M-right",r);BigInteger[] o=PMul(l,r);Observe.Put("M-value",o);Observe.Put("M-cache",PlainCache);return o;}
private BigInteger[] ObservedPAdd(BigInteger[] l,BigInteger[] r){Observe.Put("A-left",l);Observe.Put("A-right",r);BigInteger[] o=PAdd(l,r);Observe.Put("A-value",o);Observe.Put("A-cache",PlainCache);return o;}
"""
        + addmul
        + mul
        + power
        + f
        + one
        + observed_mul
        + observed_power
    )
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = (
        code.replace(marker, additions + marker)
        + "\ninternal readonly record struct TorsionElement(BigInteger[] Constant,BigInteger[] TimesY);\n"
    )
    path.write_text(code, encoding="utf8")
    program = """using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
static BigInteger[] Values(JsonElement v)=>v.EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!);BigInteger[] m=Values(row[1]);
 NativeRing plain=new(p,m),observed=new(p,m);
 plain.Configure(BigInteger.Parse(row[2].GetString()!),BigInteger.Parse(row[3].GetString()!));
 observed.Configure(BigInteger.Parse(row[2].GetString()!),BigInteger.Parse(row[3].GetString()!));
 List<object> replies=[];
 foreach(JsonElement request in row[4].EnumerateArray()){
  BigInteger e=BigInteger.Parse(request[0].GetString()!);TorsionElement value=new(Values(request[1]),Values(request[2]));
  TorsionElement a=new([],[]),b=new([],[]);bool r=false,s=false;
  try{a=plain.Power(value,e);}catch(ArgumentOutOfRangeException){r=true;}
  Observe.Events=[];
  try{b=observed.ObservedPower(value,e);}catch(ArgumentOutOfRangeException){s=true;}
  if(r!=s||!a.Constant.SequenceEqual(b.Constant)||!a.TimesY.SequenceEqual(b.TimesY)||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady)throw new Exception("Instrumentation mismatch");
  replies.Add(new{rejected=s,constant=b.Constant.Select(x=>x.ToString()).ToArray(),linear=b.TimesY.Select(x=>x.ToString()).ToArray(),cache=observed.PlainCache.Select(x=>x.ToString()).ToArray(),ready=observed.ObservedReady,events=Observe.Events});
 }
 results.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256(code.encode()).hexdigest()


def cases():
    rng = random.Random(0xA6D1B2)
    for p in (2, 17, 2**127 - 1):
        for d in (0, 1, 7, 95, 96, 97):
            a, b = rng.randrange(-p, p), rng.randrange(-p, p)
            m = tuple(rng.randrange(p) for _ in range(d)) + (1,)
            actions = []
            for e, n in (
                (0, d + 2),
                (1, d + 1),
                (2, 0),
                (3, d),
                (16, d + 1),
                (31, 2),
                (257, 1),
                (-1, 0),
                (-(2**65), 2),
            ):
                value = tuple(
                    tuple(
                        rng.randrange(
                            -(2 ** (2 * p.bit_length())), 2 ** (2 * p.bit_length())
                        )
                        for _ in range(n - i if n > i else 0)
                    )
                    for i in (0, 1)
                )
                if n:
                    value = (value[0][:-1] + (0,), value[1])
                actions.append((e, value))
            if d == 1:
                actions.append((2**31 + 1, ((3, -5), (2,))))
            yield p, m, a, b, actions


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    matrix, expected = [], []
    totals = dict(
        freshRings=0,
        powerCalls=0,
        acceptedPowers=0,
        negativeRejections=0,
        zeroExponents=0,
        rounds=0,
        pairMultiplications=0,
        polynomialMultiplications=0,
        polynomialSums=0,
        cubicReads=0,
        csharpCubicFirstFills=0,
        emptyCachedCubics=0,
        finalSquares=0,
        pythonProjectedCost=0,
        csharpProjectedCost=0,
    )
    for p, m, a, b, actions in cases():
        totals["freshRings"] += 1
        matrix.append(
            [
                str(p),
                list(map(str, m)),
                str(a),
                str(b),
                [
                    [str(e), list(map(str, v[0])), list(map(str, v[1]))]
                    for e, v in actions
                ],
            ]
        )
        plain, observed = _TorsionRing(p, a, b, m), PairObserve(p, a, b, m)
        polys = observed.polys
        observed.trace = []
        observed.polys = PolyObserve(polys, observed.trace)
        py_cache = polys._reverse_inverse
        cs_cache = (1,)
        py_f = plain.f
        cs_f = None
        replies = []
        for e, value in actions:
            totals["powerCalls"] += 1
            observed.trace.clear()
            width = max(
                4,
                len(m) - 1,
                *map(len, value),
                (len(py_cache) + 1) // 2,
                (len(cs_cache) + 1) // 2,
            )
            h = max(
                p.bit_length(),
                abs(a).bit_length(),
                abs(b).bit_length(),
                *(abs(x).bit_length() for part in value for x in part),
            )
            if e < 0:
                for ring in (plain, observed):
                    try:
                        ring.power(value, e)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("Negative pair exponent accepted")
                assert not observed.trace
                replies.append(
                    dict(
                        rejected=True,
                        constant=[],
                        linear=[],
                        cache=list(map(str, cs_cache)),
                        ready=cs_f is not None,
                        events=[],
                    )
                )
                totals["negativeRejections"] += 1
                continue
            py, py_cache, py_f, trace, work, calls = power_model(
                p, m, (b, a, 0, 1), value, e, py_cache, py_f, False, h, width
            )
            was_missing = cs_f is None
            cs, cs_cache, cs_f, cs_trace, cs_work, cs_calls = power_model(
                p, m, (b, a, 0, 1), value, e, cs_cache, cs_f, True, h, width
            )
            actual = observed.power(value, e)
            assert (
                actual
                == plain.power(value, e)
                == py
                == cs
                == manual_power(p, m, (b, a, 0, 1), value, e)
            )
            assert trace == observed.trace and calls == cs_calls
            assert py_cache == polys._reverse_inverse == plain.polys._reverse_inverse
            totals["acceptedPowers"] += 1
            totals["zeroExponents"] += not e
            totals["rounds"] += e.bit_length()
            totals["pairMultiplications"] += calls
            totals["polynomialMultiplications"] += 5 * calls
            totals["polynomialSums"] += 2 * calls
            totals["cubicReads"] += calls
            totals["csharpCubicFirstFills"] += was_missing and bool(e)
            totals["emptyCachedCubics"] += cs_f == ()
            totals["finalSquares"] += bool(e)
            totals["pythonProjectedCost"] += work
            totals["csharpProjectedCost"] += cs_work
            replies.append(
                dict(
                    rejected=False,
                    constant=list(map(str, cs[0])),
                    linear=list(map(str, cs[1])),
                    cache=list(map(str, cs_cache)),
                    ready=cs_f is not None,
                    events=cs_trace,
                )
            )
        expected.append(replies)
    work = ROOT / "outputs/research/mathematics/schoof-pair-power-host"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native = harness(work)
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
    actual = json.loads(outputs.read_text())
    if actual != expected:
        for i, (x, y) in enumerate(zip(actual, expected, strict=True)):
            for j, (u, v) in enumerate(zip(x, y, strict=True)):
                assert u == v, (i, j, u, v)
        raise AssertionError("Output shape mismatch")
    assert all(
        sha256((ROOT / n).read_bytes()).hexdigest() == h for n, h in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=pins,
        inputSha256=sha256(encoded.encode()).hexdigest(),
        nativeMethodsSourceSha256=native,
        **{k: str(v) if k.endswith("Cost") else v for k, v in totals.items()},
        scope="Pure deterministic quadratic-pair multiplication and powers. Exact original Python/C# bodies and instrumented source copies agree with independent array/state/cost models on every reached product, sum, cubic read, retained reciprocal cache and pair result. Five products, two sums and the between-products-two-and-three cubic read are observed literally. Python begins with its actual eager cubic; C# first-fill and later hits include an empty cached value. All accepted outputs agree with independent manual schoolbook pair powers. Every pair and full-power cost obeys the universal Lean potential budget, including final unused squares and validation. Negative exponents reject without arithmetic; zero returns the literal identity and does not load F. Constructor work, actual Frobenius/projection, division-polynomial memoization and full counter costs remain open. No protocol, recovery, distribution, compiler, allocation or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-pair-power-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print("PASS", totals)


if __name__ == "__main__":
    entrypoint(main)
