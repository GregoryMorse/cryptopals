"""Compositional native checks of the two actual quotient adapters."""

# Preserve literal CSharp source fragments in the isolated mathematical harness.
# ruff: noqa: E501
from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from hashlib import sha256
from types import SimpleNamespace

import check_schoof_cached_power_work as cached
import check_schoof_euclid_work as euclid
import check_schoof_pair_primitive_work as primitive
import check_schoof_reference_power_work as reference_power
import check_sea_elkies_partials as harness
from _common import ROOT, entrypoint
from check_schoof_quotient_work import charge

from Python.Set8.schoof import _polynomial_inverse_mod, _PolynomialQuotient
from Python.Set8.sea_proposal import quotient_arithmetic

MODULES = (
    "SEAQuotientReductionWork",
    "SEAQuotientProductWork",
    "SEAQuotientSumWork",
    "SEAQuotientConstantWork",
    "SEAQuotientConstructionWork",
    "SEAQuotientInverseWork",
    "SEAQuotientInverseAgreement",
    "SEAQuotientPowerWork",
    "SEAQuotientDivisionWork",
    "SEAQuotientArithmeticWork",
)
HOST_SOURCES = (
    "Python/Set8/sea_proposal.py",
    "Python/Set8/schoof.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/SeaProposal.cs",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
)
COMPONENTS = (
    "schoof-quotient-work-checks.json",
    "schoof-euclid-work-checks.json",
    "schoof-fast-reducer-work-checks.json",
    "schoof-cached-power-work-checks.json",
    "schoof-reference-power-work-checks.json",
)
WORK = ROOT / "outputs/research/sea-quotient-arithmetic"


def normalize(p, values):
    out = [v % p for v in values]
    while out and not out[-1]:
        out.pop()
    return tuple(out)


def reference_divide(p, a, b):
    a, b = list(normalize(p, a)), normalize(p, b)
    assert b
    q = [0] * max(0, len(a) - len(b) + 1)
    inverse = pow(b[-1], -1, p)
    while len(a) >= len(b):
        shift, lead = len(a) - len(b), a[-1] * inverse % p
        q[shift] = lead
        for j in range(len(b)):
            a[shift + j] = (a[shift + j] - lead * b[j]) % p
        while a and not a[-1]:
            a.pop()
    return normalize(p, q), tuple(a)


def reference_mul(p, a, b):
    if not a or not b:
        return ()
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] = (out[i + j] + x * y) % p
    return normalize(p, out)


def reference_inverse(p, m, value):
    a, b, x, y = m, value, (), (1,)
    while b:
        q, r = reference_divide(p, a, b)
        product = reference_mul(p, q, y)
        next_y = normalize(
            p,
            [
                (x[i] if i < len(x) else 0) - (product[i] if i < len(product) else 0)
                for i in range(max(len(x), len(product)))
            ],
        )
        a, b, x, y = b, r, y, next_y
    if len(a) != 1:
        return None
    scaled = tuple(v * pow(a[0], -1, p) % p for v in x)
    return reference_divide(p, scaled, m)[1]


def reference_value(p, m, call, left):
    right, op = tuple(call["right"]), call["op"]
    if op == "constant":
        return normalize(p, (call["scalar"],))
    if op in ("inverse", "div"):
        inverse = reference_inverse(p, m, left if op == "inverse" else right)
        if inverse is None or op == "inverse":
            return inverse
        return reference_divide(p, reference_mul(p, left, inverse), m)[1]
    if op in ("add", "sub"):
        sign = 1 if op == "add" else -1
        summed = tuple(
            (left[i] if i < len(left) else 0)
            + sign * (right[i] if i < len(right) else 0)
            for i in range(max(len(left), len(right)))
        )
        return reference_divide(p, summed, m)[1]
    if op == "neg":
        return normalize(p, tuple(-v for v in left))
    if op == "mul":
        return reference_divide(p, reference_mul(p, left, right), m)[1]
    assert op == "power"
    # Independent left-to-right binary schedule, without an unused final square.
    value = (1,)
    for bit in bin(call["exponent"])[2:]:
        value = reference_divide(p, reference_mul(p, value, value), m)[1]
        if bit == "1":
            value = reference_divide(p, reference_mul(p, value, left), m)[1]
    return value


def reduce_budget(csharp, h, ih, count, degree):
    if not csharp:
        return cached.dispatch_budget(h, ih, count, degree, 2 * degree) + 2
    update = (2 * h + 1) ** 2 + 2 * (3 * h + 1) ** 2 + 7
    factor = (2 * h + 1) ** 2 + (3 * h + 1) ** 2 + 4
    return (
        max(0, count - degree) * (factor + (degree + 1) * update + 8)
        + count * ((ih + h + 1) ** 2 + 2 + (2 * h + 1) ** 2 + 2 + 4)
        + euclid.inverse_budget(h)
        + 11
    )


def mul_budget(csharp, h, d):
    bits = 5 * d.bit_length() + 2 * h + 4
    return euclid.budgets(h, d)[0] + reduce_budget(csharp, h, bits, 2 * d, d) + 2


def add_budget(csharp, h, d):
    return (
        d * ((2 * h + 1) ** 2 + (2 * h + 2) ** 2 + 8)
        + 3
        + reduce_budget(csharp, h, h + 1, d, d)
        + 2
    )


def neg_budget(h, d):
    return euclid.budgets(h, d)[1] + d + 2


def call_budget(csharp, h, d, call):
    op = call["op"]
    if op == "constant":
        return reduce_budget(csharp, h, abs(call["scalar"]).bit_length(), 1, d) + 1
    if op == "inverse":
        return primitive.inverse_budget(h, d)
    if op == "div":
        return primitive.inverse_budget(h, d) + mul_budget(csharp, h, d) + 2
    if op == "neg":
        return neg_budget(h, d)
    if op == "add":
        return add_budget(csharp, h, d)
    if op == "sub":
        return neg_budget(h, d) + add_budget(csharp, h, d) + 2
    if op == "mul":
        return mul_budget(csharp, h, d)
    assert op == "power"
    bits = call["exponent"].bit_length()
    return (
        bits * (2 * mul_budget(csharp, h, d) + cached.bit_budget(bits))
        + (bits + 1) ** 2
        + 3
    )


class Model:
    def __init__(self, p, modulus, csharp):
        self.p, self.m, self.csharp = p, tuple(modulus), csharp
        self.d, self.h, self.cache = len(modulus) - 1, p.bit_length(), (1,)
        self.counts = Counter()
        width = len(modulus)
        allowance = (
            (2 * self.h + 1) ** 2
            + euclid.inverse_budget(self.h)
            + width * ((2 * self.h + 1) ** 2 + (3 * self.h + 1) ** 2 + 4)
            + 1
            + width
            + 8
        )
        work = (
            2
            if csharp
            else (
                euclid.inverse_cost(1, p)
                + sum(charge(v, 1) + charge(v, p) + 4 for v in modulus)
                + 1
                + width
                + 7
            )
        )
        assert work <= allowance
        self.counts.update(
            constructors=1, generatedWork=work, originalInputAllowance=allowance
        )

    def reduce(self, source):
        if self.csharp:
            # This wrapper accepts signed, arbitrarily large input cells.
            # Euclid's recorder has a narrower canonical-input contract.
            result, rows = euclid.division_model(self.p, self.m, source, True)
            quotient, value = (tuple(map(int, cells)) for cells in result)
            prepared = normalize(self.p, source)
            allocated = max(0, len(prepared) - self.d)
            raw_quotient = quotient + (0,) * (allocated - len(quotient))
            work = (
                euclid.norm_cost(self.p, source)
                + euclid.trim_checks(tuple(v % self.p for v in source))
                + allocated
                + rows.cost
                + euclid.norm_cost(self.p, raw_quotient)
                + euclid.trim_checks(raw_quotient)
                + euclid.inverse_cost(1, self.p)
                + 4
                + 2
            )
            return value, work
        if self.d >= 96:
            value, self.cache, _, cost = cached.fast_model(
                self.p, self.m, source, self.cache, False
            )
            return value, cost + 3
        value, cost = cached.school_model(self.p, self.m, source, False)
        return value, cost + len(source) + self.d + 6

    def mul(self, a, b):
        self.counts["modelProducts"] += 1
        if self.csharp:
            out, _, cost = reference_power.multiply_model(
                self.p, self.m, a, b, True, self.h, self.d
            )
        else:
            out, self.cache, _, cost = cached.multiply_model(
                self.p, self.m, a, b, self.cache, False, self.h, self.d
            )
        return out, cost + 2

    def add(self, a, b):
        raw = tuple(
            (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)
            for i in range(max(len(a), len(b)))
        )
        cost = (
            sum(
                charge(a[i] if i < len(a) else 0, b[i] if i < len(b) else 0) + 5
                for i in range(len(raw))
            )
            + 1
        )
        if self.csharp:
            cost += euclid.norm_cost(self.p, raw) + euclid.trim_checks(
                tuple(v % self.p for v in raw)
            )
        out, more = self.reduce(normalize(self.p, raw) if self.csharp else raw)
        return out, cost + more + 2

    def neg(self, a):
        value = tuple(-v % self.p for v in a)
        cost = sum(charge(-1, v) + charge(-v, self.p) + 4 for v in a)
        if self.csharp:
            cost += euclid.trim_checks(value) + 1
        return value, cost + len(a) + 2

    def inverse(self, a):
        record = euclid.Recorder(self.p, self.m, a, False, True, not self.csharp)
        value = euclid.reference(record, self.m, a)
        record.done(value is not None)
        self.counts["modelInverseRows"] += len(record.states) - 1
        self.counts["modelInverseAttempts"] += 1
        assert record.cost <= primitive.inverse_budget(self.h, self.d)
        return value, record.cost

    def invoke(self, call, left):
        op, right = call["op"], tuple(call["right"])
        before = self.cache
        if op == "constant":
            value, cost = self.reduce((call["scalar"],))
            cost += 1
        elif op == "add":
            value, cost = self.add(left, right)
        elif op == "sub":
            negative, cost = self.neg(right)
            value, more = self.add(left, negative)
            cost += more + 2
        elif op == "neg":
            value, cost = self.neg(left)
        elif op == "mul":
            value, cost = self.mul(left, right)
        elif op == "inverse":
            value, cost = self.inverse(left)
        elif op == "div":
            inverse, cost = self.inverse(right)
            if inverse is None:
                value = None
                cost += 1
                assert before == self.cache
            else:
                value, more = self.mul(left, inverse)
                cost += more + 2
        else:
            assert op == "power"
            exponent, base, value = call["exponent"], left, (1,)
            cost = 1 + charge(exponent, 0) + 2
            while exponent:
                cost += cached.bit_cost(exponent)
                self.counts["modelPowerRounds"] += 1
                if exponent & 1:
                    value, more = self.mul(value, base)
                    cost += more
                base, more = self.mul(base, base)
                cost += more
                exponent >>= 1
        allowance = call_budget(self.csharp, self.h, self.d, call)
        assert cost <= allowance, (self.csharp, self.d, call, cost, allowance)
        assert value == reference_value(self.p, self.m, call, left)
        assert len(self.cache) <= 2 * self.d and all(
            0 <= v < self.p for v in self.cache
        )
        if value is not None:
            assert value == normalize(self.p, value) and len(value) <= self.d
        self.counts.update(
            calls=1,
            rejected=int(value is None),
            generatedWork=cost,
            originalInputAllowance=allowance,
            retainedCacheCells=len(self.cache) if not self.csharp else 0,
        )
        return dict(
            value=None if value is None else list(map(str, value)),
            cache=None if self.csharp else list(map(str, self.cache)),
        )


def python_actual(request):
    p, m = request["p"], tuple(request["m"])
    ops = quotient_arithmetic(SimpleNamespace(coefficients=()), p, m)
    cells = [cell.cell_contents for cell in ops.constant.__closure__]
    quotient = next(value for value in cells if isinstance(value, _PolynomialQuotient))
    assert quotient.modulus == m
    values, last = [], ()
    for call in request["calls"]:
        op, left, right = (
            call["op"],
            last if call["last"] else tuple(call["left"]),
            tuple(call["right"]),
        )
        try:
            if op == "constant":
                value = ops.constant(call["scalar"])
            elif op == "inverse":
                value = _polynomial_inverse_mod(left, quotient.modulus, p)
            elif op == "neg":
                value = ops.neg(left)
            elif op == "power":
                value = ops.power(left, call["exponent"])
            else:
                value = getattr(ops, op)(left, right)
            last = value
        except ZeroDivisionError:
            value = None
        values.append(
            dict(
                value=None if value is None else list(map(str, value)),
                cache=list(map(str, quotient._reverse_inverse)),
            )
        )
    assert quotient.modulus == m
    return dict(modulus=list(map(str, m)), values=values)


def csharp_source():
    number = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    polys = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    proposal = (ROOT / "CSharp/Set8/SeaProposal.cs").read_text(encoding="utf8")
    mod = harness.block(number, "public static BigInteger Mod(")
    inverse = harness.block(number, "public static BigInteger Inverse(")
    field = harness.block(
        polys, "internal sealed class PolynomialField(BigInteger prime)"
    )
    arithmetic = harness.block(proposal, "internal sealed record Arithmetic<T>(")
    factory = harness.block(
        proposal, "internal static Arithmetic<BigInteger[]> QuotientArithmetic("
    )
    return (
        r"""using System.Numerics;
using System.Text.Json;
foreach(string line in ReadLines()) {
 using var document=JsonDocument.Parse(line); var r=document.RootElement;
 BigInteger p=BigInteger.Parse(r.GetProperty("p").GetString()!);
 BigInteger[] m=Read(r.GetProperty("m")); var original=m.ToArray();
 var ops=SeaProposal.QuotientArithmetic(new EtaModular.Relation([]),p,m);
 var field=new PolynomialField(p); var results=new List<object>(); BigInteger[] last=[];
 foreach(var call in r.GetProperty("calls").EnumerateArray()) {
  string op=call.GetProperty("op").GetString()!;
  BigInteger[] a=call.GetProperty("last").GetBoolean()?last:Read(call.GetProperty("left"));
  BigInteger[] b=Read(call.GetProperty("right")); BigInteger[]? value=null;
  try {
   value=op switch {
    "constant"=>ops.Constant(BigInteger.Parse(call.GetProperty("scalar").GetString()!)),
    "inverse"=>field.InverseMod(a,m), "neg"=>ops.Neg(a),
    "power"=>ops.Power(a,call.GetProperty("exponent").GetInt32()),
    "add"=>ops.Add(a,b), "sub"=>ops.Sub(a,b), "mul"=>ops.Mul(a,b), "div"=>ops.Div(a,b),
    _=>throw new Exception("Unknown mathematical operation")};
   last=value;
  } catch(DivideByZeroException) { }
  results.Add(new {value=value?.Select(x=>x.ToString()).ToArray(),cache=(string[]?)null});
 }
 if(!m.SequenceEqual(original))throw new Exception("The fiber was mutated");
 Console.WriteLine(JsonSerializer.Serialize(new {modulus=m.Select(x=>x.ToString()).ToArray(),values=results}));
}
static BigInteger[] Read(JsonElement values)=>values.EnumerateArray().Select(v=>BigInteger.Parse(v.GetString()!)).ToArray();
static IEnumerable<string> ReadLines(){string? line;while((line=Console.ReadLine())!=null)yield return line;}
static class EtaModular {internal sealed record Relation(BigInteger[][] Coefficients);}
static class NumberTheory {
"""
        + mod
        + "\n"
        + inverse
        + "\n}\n"
        + field
        + "\nstatic class SeaProposal {\n"
        + arithmetic
        + "\n"
        + factory
        + "\n}\n"
    )


def make_call(op, left=(), right=(), scalar=0, exponent=0, last=False):
    return dict(
        op=op,
        left=list(left),
        right=list(right),
        scalar=scalar,
        exponent=exponent,
        last=last,
    )


def cases():
    rng = random.Random(0x5EA3B2)
    matrix = []
    for p in (2, 101, 257):
        for degree in (1, 2, 3, 7, 31, 63, 64, 95, 96, 97, 128):
            for kind in ("nilpotent", "root-one", "dense"):
                if kind == "nilpotent":
                    m = [0] * degree + [1]
                elif kind == "root-one":
                    m = [-1 % p] + [0] * (degree - 1) + [1]
                else:
                    m = [rng.randrange(p) for _ in range(degree)] + [1]
                a = normalize(p, [rng.randrange(p) for _ in range(degree)])
                b = normalize(p, [rng.randrange(p) for _ in range(degree)])
                calls = [
                    make_call("constant", scalar=n)
                    for n in (0, 1, -1, -1728, (1 << 501) + 37, -(1 << 1001) + 51)
                ]
                calls += [
                    make_call("add", a, b),
                    make_call("sub", a, a),
                    make_call("mul", a, b),
                    make_call("neg", last=True),
                ]
                calls += [make_call("power", a, exponent=n) for n in (0, 1, 2, 5, 17)]
                denominators = [(), (1,), a]
                if degree >= 2:
                    denominators += [(0, 1), (1, 1), (-1 % p, 1)]
                for denominator in denominators:
                    calls += [
                        make_call("inverse", denominator),
                        make_call("div", a, denominator),
                    ]
                calls += [
                    make_call("constant", scalar=-7),
                    make_call("add", right=b, last=True),
                    make_call("power", exponent=3, last=True),
                ]
                matrix.append(dict(p=p, m=m, calls=calls, label=f"{p}/{degree}/{kind}"))
    # Repeated nonzero roots: scalar-root agreement cannot identify nilpotent classes.
    for p in (2, 101, 257):
        matrix.append(
            dict(
                p=p,
                m=[1, -2 % p, 1],
                label=f"{p}/double-root",
                calls=[
                    make_call("inverse", (1, 1)),
                    make_call("div", (1,), (-1 % p, 1)),
                    make_call("mul", (-1 % p, 1), (-1 % p, 1)),
                    make_call("power", (0, 1), exponent=17),
                ],
            )
        )
    return matrix


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    pins = [
        *HOST_SOURCES,
        "scripts/check_sea_quotient_arithmetic.py",
        "scripts/check_sea_elkies_partials.py",
        "scripts/check_schoof_pair_primitive_work.py",
        *(f"lean/{m}.lean" for m in MODULES),
    ]
    for name in COMPONENTS:
        path = "docs/benchmarks/" + name
        receipt = json.loads((ROOT / path).read_text(encoding="utf8"))
        assert receipt["passed"], name
        assert all(
            sha256((ROOT / n).read_bytes()).hexdigest() == h
            for n, h in receipt["sourceSha256"].items()
        ), name
        pins += [path, *receipt["sourceSha256"]]
    pins = tuple(dict.fromkeys(pins))
    before = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in pins}
    matrix = cases()
    if args.preflight:
        matrix = [
            matrix[0],
            next(r for r in matrix if r["label"] == "101/96/nilpotent"),
            matrix[-1],
        ]
    encoded = []
    for request in matrix:
        row = request | dict(
            p=str(request["p"]),
            m=list(map(str, request["m"])),
            x=0,
            y=0,
            coefficients=[],
        )
        row["calls"] = [
            call
            | dict(
                left=list(map(str, call["left"])),
                right=list(map(str, call["right"])),
                scalar=str(call["scalar"]),
            )
            for call in request["calls"]
        ]
        encoded.append(row)
    old_work, old_source = harness.WORK, harness.csharp_source
    harness.WORK, harness.csharp_source = WORK, csharp_source
    try:
        native = harness.native_results(encoded)
    finally:
        harness.WORK, harness.csharp_source = old_work, old_source
    totals = dict(python=Counter(), csharp=Counter())
    for request, cs in zip(matrix, native, strict=True):
        print(f"Checking {request['label']}", flush=True)
        py = python_actual(request)
        assert py["modulus"] == cs["modulus"] == list(map(str, request["m"]))
        for host, csharp, actual in (("python", False, py), ("csharp", True, cs)):
            model = Model(request["p"], request["m"], csharp)
            last = ()
            expected = []
            for call in request["calls"]:
                left = last if call["last"] else tuple(call["left"])
                result = model.invoke(call, left)
                expected.append(result)
                if result["value"] is not None:
                    last = tuple(map(int, result["value"]))
            harness.same(actual["values"], expected, (request["label"], host))
            totals[host].update(model.counts)
            print(f"  {host}: {model.counts['calls']} calls passed", flush=True)
        assert [r["value"] for r in py["values"]] == [r["value"] for r in cs["values"]]
    assert before == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in pins}, (
        "Source changed during checks"
    )
    if not args.preflight:
        report = dict(
            passed=True,
            pureMathematicsOnly=True,
            cases=len(matrix),
            callsPerHost=totals["python"]["calls"],
            totals=totals,
            sourcesStableDuringRun=True,
            independentPolynomialReference=True,
            componentReceipts=list(COMPONENTS),
            sourceSha256=before,
            scope="Actual generic quotient-factory operations, ordinary inverse and retained Python reciprocal-cache values agree with compositional cost models and an independent polynomial reference. Original degree/field/constant/exponent budgets hold on successful and rejected calls. Inner arithmetic schedules use the source-pinned component receipts. Counts prefixed model are mathematical schedule counts; prices are arithmetic/control units, not native timings. Repeated factors, nilpotents, degree-96 dispatch, degree-64 convolution, signed large constants, zero exponents and failed inverses are covered. Whole sparse partials and target-program cost compositions remain open.",
        )
        (ROOT / "docs/benchmarks/sea-quotient-arithmetic-checks.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(
        f"PASS {len(matrix)} quotient-adapter cases; {totals['python']['calls']} calls per host"
    )


if __name__ == "__main__":
    entrypoint(main)
