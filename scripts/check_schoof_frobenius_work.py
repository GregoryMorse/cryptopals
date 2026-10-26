"""Exact native Frobenius calls and projection traces, including root signs."""

# Retain literal source statements in the offline C# harness.
# ruff: noqa: E501
from __future__ import annotations

import json
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_cached_power_work import (
    bit_budget,
    bit_cost,
    multiply_model,
    reference,
)
from check_schoof_euclid_work import norm_cost, trim_checks
from check_schoof_newton_cache_work import command, event
from check_schoof_pair_power_work import (
    SOURCES as PAIR_SOURCES,
)
from check_schoof_pair_power_work import (
    harness as pair_harness,
)
from check_schoof_pair_power_work import (
    miss_budget,
    reduction,
    sum_budget,
)
from check_schoof_quotient_work import charge, source_slice

from Python.Set8.schoof import _PolynomialQuotient, _TorsionComponent

MODULES = (
    "SchoofPreparationPrimitivesWork",
    "SchoofProjectionWork",
    "SchoofFrobeniusWork",
    "SchoofFrobeniusWorkMeaning",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_frobenius_work.py",)
        + PAIR_SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def reduce_budget(h, d, width):
    return miss_budget(h, d, width) - 1


def projection_budget(h, d, width):
    from check_schoof_cached_power_work import mul_budget

    return (
        3 * reduce_budget(h, d, width)
        + mul_budget(h, d, width)
        + sum_budget(h, d, width)
        + 6
    )


class Model:
    def __init__(self, p, m, a, b, cache, f, root, x, csharp, h, width):
        self.p, self.m, self.a, self.b = p, m, a, b
        self.cache, self.f, self.root, self.x = cache, f, root, x
        self.csharp, self.h, self.width = csharp, h, width
        self.trace = []
        self.work = 0
        self.counts = dict(
            powerCalls=0,
            rounds=0,
            powerProducts=0,
            extraProducts=0,
            sums=0,
            explicitReductions=0,
            cubicReads=0,
            cubicFills=0,
            projections=0,
            finalSquares=0,
        )

    def reduce(self, values):
        out, self.cache, cost = reduction(
            self.p, self.m, values, self.cache, self.csharp
        )
        cost += len(values) + 2
        assert cost <= reduce_budget(self.h, len(self.m) - 1, self.width)
        self.trace.extend(
            [
                event("R-input", values),
                event("R-value", out),
                event("R-cache", self.cache),
            ]
        )
        self.work += cost
        self.counts["explicitReductions"] += 1
        return out

    def mul(self, left, right):
        out, self.cache, _, cost = multiply_model(
            self.p, self.m, left, right, self.cache, self.csharp, self.h, self.width
        )
        self.trace.extend(
            [
                event("M-left", left),
                event("M-right", right),
                event("M-value", out),
                event("M-cache", self.cache),
            ]
        )
        self.work += cost
        return out

    def add(self, left, right):
        n = max(len(left), len(right))
        pairs = [
            (left[i] if i < len(left) else 0, right[i] if i < len(right) else 0)
            for i in range(n)
        ]
        raw = tuple(a + b for a, b in pairs)
        prep = sum(charge(a, b) + 5 for a, b in pairs) + 1
        if self.csharp:
            prep += norm_cost(self.p, raw) + trim_checks(tuple(x % self.p for x in raw))
        values = tuple(x % self.p for x in raw) if self.csharp else raw
        if self.csharp:
            while values and values[-1] == 0:
                values = values[:-1]
        out, self.cache, cost = reduction(
            self.p, self.m, values, self.cache, self.csharp
        )
        cost += prep + 2
        assert cost <= sum_budget(self.h, len(self.m) - 1, self.width)
        self.work += cost
        self.trace.extend(
            [
                event("A-left", left),
                event("A-right", right),
                event("A-value", out),
                event("A-cache", self.cache),
            ]
        )
        self.counts["sums"] += 1
        return out

    def power(self, value, exponent):
        assert exponent >= 0
        self.trace.extend(
            [event("power-input", value), event("power-exponent", (exponent,))]
        )
        original, base = exponent, value
        acc = (1,)
        self.work += 1 + charge(original, 0) + 2
        self.counts["powerCalls"] += 1
        self.counts["finalSquares"] += bool(exponent)
        while exponent:
            self.work += bit_cost(exponent)
            self.counts["rounds"] += 1
            if exponent & 1:
                acc = self.mul(acc, value)
                self.counts["powerProducts"] += 1
            value = self.mul(value, value)
            self.counts["powerProducts"] += 1
            exponent >>= 1
        assert acc == reference(self.p, self.m, base, original)
        self.trace.append(event("power-value", acc))
        return acc

    def load(self):
        self.trace.append(event("f-miss", (int(self.f is None),)))
        self.counts["cubicReads"] += 1
        if self.f is None:
            # The load wrapper charges one extra unit beyond reduce().
            self.f = self.reduce((self.b, self.a, 0, 1))
            self.work += 1
            self.counts["cubicFills"] += 1
        else:
            self.work += 2
        self.trace.append(event("f-value", self.f))
        return self.f

    def project(self, value):
        start = self.work
        c, t = self.reduce(value[0]), self.reduce(value[1])
        self.counts["projections"] += 1
        if self.root is None:
            self.work += 4
            out = (c, t)
        else:
            if self.csharp:
                root = self.reduce(self.root)
            else:
                root = self.root
                self.work += 2
            out = (self.add(c, self.mul(t, root)), ())
            self.counts["extraProducts"] += 1
            self.work += 6
        assert self.work - start <= projection_budget(
            self.h, len(self.m) - 1, self.width
        )
        return out

    def frobenius(self, field):
        assert field > 0 and field % 2 == 1
        before = (
            miss_budget(self.h, len(self.m) - 1, self.width) if self.f is None else 0
        )
        if self.csharp:
            x = self.reduce((0, 1))
        else:
            x = self.x
            self.work += 2
        xp = self.power(x, field)
        xpp = self.power(xp, field)
        half = self.power(self.load(), (field - 1) // 2)
        hp = self.power(half, field)
        second = self.mul(half, hp)
        self.counts["extraProducts"] += 1
        yp = self.project(((), half))
        ypp = self.project(((), second))
        self.work += charge(field, 2) + charge(field, 1) + charge(field - 1, 2) + 9 + 12
        bits = field.bit_length()
        from check_schoof_cached_power_work import mul_budget

        pb = (
            bits
            * (2 * mul_budget(self.h, len(self.m) - 1, self.width) + bit_budget(bits))
            + (bits + 1) ** 2
            + 3
        )
        bound = (
            reduce_budget(self.h, len(self.m) - 1, self.width)
            + 4 * pb
            + mul_budget(self.h, len(self.m) - 1, self.width)
            + 2 * projection_budget(self.h, len(self.m) - 1, self.width)
            + (bits + 2) ** 2
            + 2 * (bits + 3) ** 2
            + 9
            + 14
        )
        assert self.work <= bound + before and self.f is not None
        assert self.counts["powerCalls"] == 4
        assert (
            self.counts["rounds"]
            == 3 * field.bit_length() + ((field - 1) // 2).bit_length()
        )
        assert (
            self.counts["powerProducts"]
            == 3 * (field.bit_length() + field.bit_count())
            + ((field - 1) // 2).bit_length()
            + ((field - 1) // 2).bit_count()
        )
        return (((xp, ()), yp, ((1,), ())), ((xpp, ()), ypp, ((1,), ())))


class PolyObserve:
    def __init__(self, polys, trace):
        self.polys, self.trace = polys, trace

    def __getattr__(self, name):
        return getattr(self.polys, name)

    def reduce(self, values):
        out = self.polys.reduce(values)
        self.trace.extend(
            [
                event("R-input", values),
                event("R-value", out),
                event("R-cache", self.polys._reverse_inverse),
            ]
        )
        return out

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

    def power(self, value, exponent):
        if exponent >= 0:
            self.trace.extend(
                [event("power-input", value), event("power-exponent", (exponent,))]
            )
        out = _PolynomialQuotient.power(self, value, exponent)
        self.trace.append(event("power-value", out))
        return out


class ComponentObserve(_TorsionComponent):
    @property
    def f(self):
        self.trace.extend([event("f-miss", (0,)), event("f-value", self._stored_f)])
        return self._stored_f

    @f.setter
    def f(self, value):
        self._stored_f = value


def encode(images):
    return [
        [
            [list(map(str, coordinate[0])), list(map(str, coordinate[1]))]
            for coordinate in point
        ]
        for point in images
    ]


def harness(work):
    project, config, _ = pair_harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    power = source_slice(
        source,
        "    private BigInteger[] PPower(",
        "    internal (TorsionPoint First, TorsionPoint Second) FrobeniusPoints(",
    )
    frob = source_slice(
        source,
        "    internal (TorsionPoint First, TorsionPoint Second) FrobeniusPoints(",
        "    internal TorsionPoint Infinity",
    )
    projection = source_slice(
        source, "    internal TorsionElement Project(", "    private BigInteger[] Norm("
    )
    x = source_slice(
        source, "    internal TorsionElement X =>", "    internal TorsionElement Y =>"
    )
    observed_power = power.replace(
        "private BigInteger[] PPower(", "private BigInteger[] ObservedPPower(", 1
    ).replace("PMul(", "ObservedPMul(")
    marker = "        BigInteger[] result = [1];"
    assert observed_power.count(marker) == 1
    observed_power = observed_power.replace(
        marker,
        '        Observe.Put("power-input",value);Observe.Put("power-exponent",new BigInteger[]{exponent});\n'
        + marker,
    )
    observed_power = observed_power.replace(
        "        return result;",
        '        Observe.Put("power-value",result);return result;',
    )
    observed_project = (
        projection.replace(
            "TorsionElement Project(", "TorsionElement ObservedProject(", 1
        )
        .replace("Reduce(", "ObservedReduction(")
        .replace("PAdd(", "ObservedPAdd(")
        .replace("PMul(", "ObservedPMul(")
    )
    observed_frob = (
        frob.replace("FrobeniusPoints(", "ObservedFrobeniusPoints(", 1)
        .replace("PPower(", "ObservedPPower(")
        .replace("PMul(", "ObservedPMul(")
        .replace("Project(", "ObservedProject(")
        .replace("X.Constant", "ObservedX.Constant")
        .replace("PPower(F,", "PPower(ObservedF,")
    )
    assert observed_frob.count("ObservedF,") == 1
    observed_x = x.replace(
        "TorsionElement X =>", "TorsionElement ObservedX =>", 1
    ).replace("Reduce(", "ObservedReduction(")
    additions = (
        """private BigInteger[]? yRoot;
internal void SetRoot(BigInteger[]? value){yRoot=value;}
private BigInteger[] ObservedReduction(BigInteger[] values){BigInteger[] output=Reduce(values);Observe.Put("R-input",values);Observe.Put("R-value",output);Observe.Put("R-cache",PlainCache);return output;}
"""
        + x
        + projection
        + power
        + frob
        + observed_x
        + observed_project
        + observed_power
        + observed_frob
    )
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    fmarker = "_observedF??=Reduce([b,a,0,1])"
    assert code.count(fmarker) == 1
    code = code.replace(fmarker, "_observedF??=ObservedReduction([b,a,0,1])")
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = (
        code.replace(marker, additions + marker)
        + "\ninternal readonly record struct TorsionPoint(TorsionElement X,TorsionElement Y,TorsionElement Z);\n"
    )
    path.write_text(code, encoding="utf8")
    program = """using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
static BigInteger[] Values(JsonElement v)=>v.EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
static string[][] Element(TorsionElement v)=>[v.Constant.Select(x=>x.ToString()).ToArray(),v.TimesY.Select(x=>x.ToString()).ToArray()];
static string[][][] Point(TorsionPoint v)=>[Element(v.X),Element(v.Y),Element(v.Z)];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!);BigInteger[] m=Values(row[1]);
 NativeRing plain=new(p,m),observed=new(p,m);
 foreach(NativeRing ring in new[]{plain,observed}){ring.Configure(BigInteger.Parse(row[2].GetString()!),BigInteger.Parse(row[3].GetString()!));ring.SetRoot(row[4].ValueKind==JsonValueKind.Null?null:Values(row[4]));}
 List<object> replies=[];
 foreach(JsonElement e in row[5].EnumerateArray()){
  BigInteger field=BigInteger.Parse(e.GetString()!);bool r=false,s=false;
  (TorsionPoint First,TorsionPoint Second) a=default,b=default;
  try{a=plain.FrobeniusPoints(field);}catch(ArgumentException){r=true;}
  Observe.Events=[];
  try{b=observed.ObservedFrobeniusPoints(field);}catch(ArgumentException){s=true;}
  string[][][][] images=s?[]:[Point(b.First),Point(b.Second)];
  if(r!=s||(!s&&JsonSerializer.Serialize(new[]{Point(a.First),Point(a.Second)})!=JsonSerializer.Serialize(images))||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady)throw new Exception("Frobenius instrumentation mismatch");
  replies.Add(new{rejected=s,images,cache=observed.PlainCache.Select(x=>x.ToString()).ToArray(),ready=observed.ObservedReady,events=Observe.Events});
 }
 results.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256(code.encode()).hexdigest()


def cases():
    for p in (17, 257):
        for d in (0, 1, 7, 95, 96, 97):
            m = tuple((i * i + 3 * i + 5) % p for i in range(d)) + (1,)
            yield p, m, -p + 3, 2 * p - 4, None, 0
        for k in (2, 4, 49):
            a, b = 3, -4
            raw = [0] * (2 * k + 1)
            raw[0] = -b
            raw[1] = -a
            raw[3] = -1
            raw[2 * k] = 1
            m = tuple(x % p for x in raw)
            for sign in (-1, 1):
                # Same root class, with signed unreduced representatives past d.
                root = [0] * (len(m) + 3)
                root[k] = sign
                for i, x in enumerate(m):
                    root[i + 3] += x
                root[0] += p
                yield p, m, a, b, tuple(root), sign
    p = 2**127 - 1
    yield p, (3, 1), -3, 5, None, 0
    for sign in (-1, 1):
        yield p, (4, p - 3, 0, p - 1, 1), 3, -4, (0, 0, sign), sign


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    matrix, expected = [], []
    totals = dict(
        freshComponents=0,
        signedRootComponents=0,
        negativeRootComponents=0,
        calls=0,
        acceptedCalls=0,
        evenRejections=0,
        negativeOddRejections=0,
        pythonProjectedCost=0,
        csharpProjectedCost=0,
    )
    count_sums = {False: {}, True: {}}
    for p, m, a, b, root, sign in cases():
        totals["freshComponents"] += 1
        totals["signedRootComponents"] += root is not None
        totals["negativeRootComponents"] += sign == -1
        fields = (2, -1, p, 1, p)
        matrix.append(
            [
                str(p),
                list(map(str, m)),
                str(a),
                str(b),
                None if root is None else list(map(str, root)),
                list(map(str, fields)),
            ]
        )
        plain = _TorsionComponent(p, a, b, m, root)
        if root is not None:
            k = (len(m) - 1) // 2
            assert plain.y_root == (0,) * k + (sign % p,)
        observed = ComponentObserve.__new__(ComponentObserve)
        observed.trace = []
        ComponentObserve.__init__(observed, p, a, b, m, root)
        polys = observed.polys
        observed.polys = PolyObserve(polys, observed.trace)
        py_cache = polys._reverse_inverse
        cs_cache = (1,)
        py_f = plain.f
        cs_f = None
        py_root = plain.y_root
        h = max(
            p.bit_length(),
            abs(a).bit_length(),
            abs(b).bit_length(),
            *(abs(x).bit_length() for x in (root or (0,))),
        )
        width = max(4, len(m) - 1, len(root or ()), (len(py_cache) + 1) // 2)
        replies = []
        for field in fields:
            totals["calls"] += 1
            observed.trace.clear()
            if field <= 0 or field % 2 != 1:
                for component in (plain, observed):
                    try:
                        component.frobenius_points(field)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("Invalid Frobenius field accepted")
                assert not observed.trace
                trace = []
                if field < 0 and field % 2 == 1:
                    out, cs_cache, _ = reduction(p, m, (0, 1), cs_cache, True)
                    trace = [
                        event("R-input", (0, 1)),
                        event("R-value", out),
                        event("R-cache", cs_cache),
                    ]
                    totals["negativeOddRejections"] += 1
                else:
                    totals["evenRejections"] += 1
                replies.append(
                    dict(
                        rejected=True,
                        images=[],
                        cache=list(map(str, cs_cache)),
                        ready=cs_f is not None,
                        events=trace,
                    )
                )
                continue
            py = Model(p, m, a, b, py_cache, py_f, py_root, plain.x[0], False, h, width)
            cs = Model(p, m, a, b, cs_cache, cs_f, root, (), True, h, width)
            py_out, cs_out = py.frobenius(field), cs.frobenius(field)
            actual = observed.frobenius_points(field)
            assert actual == plain.frobenius_points(field) == py_out == cs_out
            assert observed.trace == py.trace
            assert py.cache == polys._reverse_inverse == plain.polys._reverse_inverse
            py_cache, py_f = py.cache, py.f
            cs_cache, cs_f = cs.cache, cs.f
            assert all(
                len(c) <= len(m) - 1 or c == (1,)
                for point in actual
                for coord in point
                for c in coord
            )
            totals["acceptedCalls"] += 1
            totals["pythonProjectedCost"] += py.work
            totals["csharpProjectedCost"] += cs.work
            for model in (py, cs):
                for key, value in model.counts.items():
                    count_sums[model.csharp][key] = (
                        count_sums[model.csharp].get(key, 0) + value
                    )
            replies.append(
                dict(
                    rejected=False,
                    images=encode(cs_out),
                    cache=list(map(str, cs.cache)),
                    ready=cs.f is not None,
                    events=cs.trace,
                )
            )
        expected.append(replies)
    work = ROOT / "outputs/research/mathematics/schoof-frobenius-host"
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
        pythonCounts=count_sums[False],
        csharpCounts=count_sums[True],
        scope="Pure deterministic actual Frobenius/projection calls from prepared rings. Original Python/C# bodies, source instrumented copies and independent array/state/cost models agree on every separate power, polynomial product/sum, direct reduction, retained reciprocal cache, lazy cubic read and returned projective coordinate. Every polynomial power also agrees with an independent manual schoolbook route. Both root signs, unreduced signed root representatives, threshold degrees, zero half-exponent at characteristic parameter one, reused state and 127-bit fields are covered. Four source powers, final unused squares, additional product and both real projections obey universal Lean work bounds. Even inputs reject before arithmetic; negative odd C# inputs reduce X before the inner power rejects, while Python reads its stored X. These rejection traces are tested, not yet a formal complete signed API cost theorem. One-time modulus/eager-value construction, root-validation initialization, memoized division polynomials and whole-counter costs remain open. No protocol, distribution, compiler, allocation or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-frobenius-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print("PASS", totals, "COUNTS", count_sums)


if __name__ == "__main__":
    entrypoint(main)
