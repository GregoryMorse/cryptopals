"""Actual quotient/tangent sparse partials and compositional mathematical costs."""

# Keep literal CSharp mathematical source fragments intact.
# ruff: noqa: E501
from __future__ import annotations

import argparse
import dataclasses
import json
import math
import random
from collections import Counter
from hashlib import sha256
from types import SimpleNamespace

import check_sea_elkies_partials as partials
import check_sea_quotient_arithmetic as quotient
from _common import ROOT, entrypoint

from Python.Set8.schoof import _PolynomialQuotient
from Python.Set8.sea_proposal import field_arithmetic, quotient_arithmetic
from Python.Set8.sea_regular import _jets

MODULES = (
    "SEAStateResult",
    "SEASparsePartialCore",
    "SEASparsePartialWork",
    "SEASparsePartialSemantics",
    "SEAQuotientPartialInstance",
    "SEAQuotientPartialWork",
    "SEATangentPartialInstance",
    "SEATangentPartialWork",
    "SEASparsePartialInputs",
)
COMPONENTS = (
    "sea-quotient-arithmetic-checks.json",
    "sea-field-tangent-checks.json",
    "sea-elkies-partial-checks.json",
)
WORK = ROOT / "outputs/research/sea-sparse-partials"


def csharp_source():
    def source(n):
        return (ROOT / n).read_text(encoding="utf8")

    number, polys, proposal, regular = map(
        source,
        (
            "CSharp/Set8/NumberTheory.cs",
            "CSharp/Set8/Schoof.cs",
            "CSharp/Set8/SeaProposal.cs",
            "CSharp/Set8/SeaRegular.cs",
        ),
    )
    field_start = proposal.index(
        "internal static Arithmetic<BigInteger> FieldArithmetic("
    )
    scalar_factory = proposal[field_start : proposal.index(";", field_start) + 1]
    jets = partials.block(
        regular, "private static SeaProposal.Arithmetic<Jet<T>> Jets<T>("
    ).replace("private static", "internal static", 1)
    return (
        r"""using System.Numerics;
using System.Text.Json;
foreach(string line in ReadLines()) {
 using var document=JsonDocument.Parse(line); var r=document.RootElement;
 BigInteger p=BigInteger.Parse(r.GetProperty("p").GetString()!);
 var rows=r.GetProperty("coefficients").EnumerateArray().Select(Read).ToArray();
 var relation=new EtaModular.Relation(rows); object result;
 if(r.GetProperty("mode").GetString()=="quotient") {
  var m=Read(r.GetProperty("m")); var original=m.ToArray();
  result=Run(SeaProposal.QuotientArithmetic(relation,p,m),r,Read,v=>v.Select(x=>x.ToString()).ToArray());
  if(!m.SequenceEqual(original))throw new Exception("Mutated quotient modulus");
 } else {
  var scalar=SeaProposal.FieldArithmetic(relation,p);
  result=Run(SeaRegular.Jets(scalar),r,v=>{var a=Read(v);return new SeaRegular.Jet<BigInteger>(a[0],a[1]);},
    v=>new string[]{v.Value.ToString(),v.Tangent.ToString()});
 }
 Console.WriteLine(JsonSerializer.Serialize(result));
}
static object Run<T>(SeaProposal.Arithmetic<T> raw,JsonElement r,Func<JsonElement,T> read,Func<T,object> encode) {
 var events=new List<object[]>();
 T Constant(BigInteger n){var v=raw.Constant(n);events.Add(["constant",n.ToString(),encode(v)]);return v;}
 T Binary(string kind,Func<T,T,T> operation,T a,T b){var v=operation(a,b);events.Add([kind,encode(a),encode(b),encode(v)]);return v;}
 T Power(T a,int n){var v=raw.Power(a,n);events.Add(["power",encode(a),n,encode(v)]);return v;}
 var ops=raw with{Constant=Constant,Add=(a,b)=>Binary("add",raw.Add,a,b),Mul=(a,b)=>Binary("mul",raw.Mul,a,b),Power=Power};
 var value=ops.Partial(read(r.GetProperty("a")),read(r.GetProperty("b")),r.GetProperty("dx").GetInt32(),r.GetProperty("dy").GetInt32());
 return new{value=encode(value),events};
}
static BigInteger[] Read(JsonElement v)=>v.EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
static IEnumerable<string> ReadLines(){string? line;while((line=Console.ReadLine())!=null)yield return line;}
static class EtaModular{internal sealed record Relation(BigInteger[][] Coefficients);}
static class NumberTheory {
"""
        + "\n".join(
            partials.block(number, marker)
            for marker in (
                "public static BigInteger Mod(",
                "public static BigInteger Inverse(",
                "public static BigInteger PowModManual(",
            )
        )
        + "\n}\n"
        + partials.block(
            polys, "internal sealed class PolynomialField(BigInteger prime)"
        )
        + "\nstatic class SeaProposal {\n"
        + partials.block(proposal, "internal sealed record Arithmetic<T>(")
        + "\n"
        + scalar_factory
        + "\n"
        + partials.block(
            proposal, "internal static Arithmetic<BigInteger[]> QuotientArithmetic("
        )
        + "\n}\nstatic class SeaRegular {\ninternal readonly record struct Jet<T>(T Value,T Tangent);\n"
        + jets
        + "\n}\n"
    )


def encode(value):
    return list(map(str, value))


def python_actual(request):
    relation = SimpleNamespace(coefficients=tuple(map(tuple, request["coefficients"])))
    if request["mode"] == "quotient":
        raw = quotient_arithmetic(relation, request["p"], tuple(request["m"]))
        q = next(
            c.cell_contents
            for c in raw.constant.__closure__
            if isinstance(c.cell_contents, _PolynomialQuotient)
        )
    else:
        raw = _jets(field_arithmetic(relation, request["p"]))
        q = None
    events, caches = [], []

    def observed(op):
        function = getattr(raw, op)

        def call(*args):
            value = function(*args)
            encoded = (
                [str(args[0])]
                if op == "constant"
                else [encode(args[0]), args[1]]
                if op == "power"
                else list(map(encode, args))
            )
            events.append([op, *encoded, encode(value)])
            caches.append(None if q is None else tuple(q._reverse_inverse))
            return value

        return call

    ops = dataclasses.replace(
        raw, **{name: observed(name) for name in ("constant", "add", "mul", "power")}
    )
    value = ops.partial(
        tuple(request["a"]), tuple(request["b"]), request["dx"], request["dy"]
    )
    return dict(value=encode(value), events=events), caches


def jet_constant_budget(p, bits):
    return partials.normal_budget(p, bits) + 1 + partials.normal_budget(p, 0) + 3


def jet_power_budget(p, bits):
    control = 2 * (2 * (bits + 1) + 1) ** 2 + 3
    return (
        2 * partials.power_budget(p, p.bit_length(), bits)
        + partials.normal_budget(p, bits)
        + 1
        + 2 * partials.scalar_budget(p, p.bit_length())
        + 7
        + control
    )


def prices(request, csharp):
    p, matrix, dx, dy = (request[n] for n in ("p", "coefficients", "dx", "dy"))
    rows, columns, bits = len(matrix), request["width"], request["coefficientBits"]
    height = bits + dx * rows.bit_length() + dy * columns.bit_length()
    exponents = max(rows.bit_length(), columns.bit_length())
    if request["mode"] == "quotient":
        d, h = len(request["m"]) - 1, p.bit_length()
        return dict(
            constant=quotient.reduce_budget(csharp, h, height, 1, d) + 1,
            add=quotient.add_budget(csharp, h, d),
            mul=quotient.mul_budget(csharp, h, d),
            power=quotient.call_budget(
                csharp, h, d, quotient.make_call("power", exponent=(1 << exponents) - 1)
            ),
        )
    scalar = partials.scalar_budget(p, p.bit_length())
    return dict(
        constant=jet_constant_budget(p, height),
        add=2 * scalar + 2,
        mul=4 * scalar + 4,
        power=jet_power_budget(p, exponents),
    )


def falling(index, count, coefficient):
    work = partials.charge(count, 0) + 2
    for k in range(count):
        work += (
            partials.charge(k, count)
            + partials.charge(index, k)
            + partials.charge(coefficient, index - k)
            + partials.charge(k, 1)
            + 6
        )
        coefficient *= index - k
    return coefficient, work + partials.charge(count, count) + 1


def reference(request):
    """Repeated formal derivatives, followed by independent ring evaluation."""
    rows = [list(row) for row in request["coefficients"]]
    for _ in range(request["dx"]):
        rows = [[i * c for c in row] for i, row in enumerate(rows)][1:]
    for _ in range(request["dy"]):
        rows = [[j * c for j, c in enumerate(row)][1:] for row in rows]
    p = request["p"]
    if request["mode"] == "quotient":
        m = tuple(request["m"])

        def add(a, b):
            return quotient.reference_divide(
                p,
                quotient.normalize(
                    p,
                    [
                        *(
                            (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)
                            for i in range(max(len(a), len(b)))
                        )
                    ],
                ),
                m,
            )[1]

        def mul(a, b):
            return quotient.reference_divide(p, quotient.reference_mul(p, a, b), m)[1]

        def constant(n):
            return quotient.normalize(p, (n,))
    else:

        def add(a, b):
            return ((a[0] + b[0]) % p, (a[1] + b[1]) % p)

        def mul(a, b):
            return (a[0] * b[0] % p, (a[1] * b[0] + a[0] * b[1]) % p)

        def constant(n):
            return (n % p, 0)

    # Horner's method is independent of the native monomial/power schedule.
    value = constant(0)
    for row in reversed(rows):
        term = constant(0)
        for coefficient in reversed(row):
            term = add(mul(term, tuple(request["b"])), constant(coefficient))
        value = add(mul(value, tuple(request["a"])), term)
    return value


def model(request, csharp):
    p, dx, dy, matrix = (request[n] for n in ("p", "dx", "dy", "coefficients"))
    quotes = prices(request, csharp)
    events, caches = [], []
    q = (
        quotient.Model(p, request["m"], csharp)
        if request["mode"] == "quotient"
        else None
    )
    totals = Counter(calls=0, terms=0, fallingProducts=0)
    work = 0

    def call(op, *args):
        nonlocal work
        if op == "constant":
            cap = (
                request["coefficientBits"]
                + dx * len(matrix).bit_length()
                + dy * request["width"].bit_length()
            )
            assert abs(args[0]).bit_length() <= cap
        if op == "power":
            assert args[1].bit_length() <= max(
                len(matrix).bit_length(), request["width"].bit_length()
            )
        if q is not None:
            before = q.counts["generatedWork"]
            invocation = (
                quotient.make_call(op, scalar=args[0])
                if op == "constant"
                else quotient.make_call(op, args[0], exponent=args[1])
                if op == "power"
                else quotient.make_call(op, args[0], args[1])
            )
            result = q.invoke(invocation, tuple(invocation["left"]))
            value = tuple(map(int, result["value"]))
            charged = q.counts["generatedWork"] - before
        else:
            if op == "constant":
                value = (args[0] % p, 0)
                charged = jet_constant_budget(p, abs(args[0]).bit_length())
            elif op == "add":
                value = ((args[0][0] + args[1][0]) % p, (args[0][1] + args[1][1]) % p)
                charged = quotes[op]
            elif op == "mul":
                a, b = args
                value = (a[0] * b[0] % p, (a[1] * b[0] + a[0] * b[1]) % p)
                charged = quotes[op]
            else:
                a, n = args
                value = (pow(a[0], n, p), n * pow(a[0], max(n - 1, 0), p) * a[1] % p)
                # A conservative, previously proved body allowance, not a native timing.
                charged = jet_power_budget(p, n.bit_length())
        assert charged <= quotes[op], (op, charged, quotes[op])
        work += charged
        encoded = (
            [str(args[0])]
            if op == "constant"
            else [encode(args[0]), args[1]]
            if op == "power"
            else list(map(encode, args))
        )
        events.append([op, *encoded, encode(value)])
        caches.append(None if q is None else q.cache)
        totals["calls"] += 1
        return value

    value = call("constant", 0)
    work += 1
    for i, row in enumerate(matrix):
        if i < dx:
            continue
        for j, coefficient in enumerate(row):
            if j < dy or not coefficient:
                continue
            original = coefficient
            coefficient, first = falling(i, dx, coefficient)
            coefficient, second = falling(j, dy, coefficient)
            assert coefficient == original * math.prod(
                range(i - dx + 1, i + 1)
            ) * math.prod(range(j - dy + 1, j + 1))
            term = call(
                "mul",
                call("power", tuple(request["a"]), i - dx),
                call("power", tuple(request["b"]), j - dy),
            )
            value = call("add", value, call("mul", call("constant", coefficient), term))
            work += (
                first
                + second
                + partials.charge(i, dx)
                + partials.charge(j, dy)
                + 6
                + 5
                + 2
            )
            totals.update(terms=1, fallingProducts=dx + dy)
    work += partials.control_cost(request, csharp)
    rows, cols, h = len(matrix), request["width"], request["coefficientBits"]
    term_budget = (
        2 * quotes["power"]
        + 2 * quotes["mul"]
        + quotes["constant"]
        + 5
        + partials.falling_budget(rows, h, dx)
        + partials.falling_budget(cols, h + dx * rows.bit_length(), dy)
        + (2 * rows.bit_length() + 1) ** 2
        + (2 * cols.bit_length() + 1) ** 2
        + 6
    )
    control = (2 * ((rows + cols + dx + dy + 2).bit_length() + h + 2) + 1) ** 2
    controls = (
        rows * (cols * (3 * control + 6) + 2 * control + 5 + 2 * control + 4)
        + 2 * control
        + 5
    )
    allowance = (
        quotes["constant"]
        + rows * cols * (term_budget + quotes["add"] + 2)
        + 1
        + controls
    )
    assert work <= allowance, (request["label"], csharp, work, allowance)
    assert value == reference(request), request["label"]
    totals.update(compositionalWorkAllowance=work, originalInputAllowance=allowance)
    return dict(value=encode(value), events=events), caches, totals


def cases():
    rng = random.Random(0x5EA3B2B)
    output = []
    orders = ((0, 0), (1, 0), (0, 1), (1, 1), (2, 2), (9, 0), (0, 9))
    for p in (2, 101):
        matrix = [[], [0, p, -3], [5, 0, (1 << 603) + 47, -p], [], [1]]
        for degree in (1, 2, 63, 64, 95, 96, 97):
            for kind in ("nilpotent", "dense"):
                m = (
                    [0] * degree
                    if kind == "nilpotent"
                    else [rng.randrange(p) for _ in range(degree)]
                ) + [1]
                a = quotient.normalize(p, [rng.randrange(p) for _ in range(degree)])
                b = quotient.normalize(p, [rng.randrange(p) for _ in range(degree)])
                for dx, dy in orders:
                    output.append(
                        dict(
                            mode="quotient",
                            p=p,
                            m=m,
                            a=a,
                            b=b,
                            dx=dx,
                            dy=dy,
                            coefficients=matrix,
                            label=f"q/{p}/{degree}/{kind}/{dx}/{dy}",
                        )
                    )
    for p in (2, 3, 5, 101, 257):
        for a, b in (((0, 1), (1, 0)), ((1, 0), (p - 1, 1)), ((p - 1, p - 1), (0, 1))):
            for dx, dy in orders:
                output.append(
                    dict(
                        mode="tangent",
                        p=p,
                        m=[],
                        a=a,
                        b=b,
                        dx=dx,
                        dy=dy,
                        coefficients=[
                            [],
                            [0, p, -3],
                            [5, 0, -(1 << 401) + 17, -p],
                            [],
                            [1],
                        ],
                        label=f"j/{p}/{a}/{b}/{dx}/{dy}",
                    )
                )
    for mode in ("quotient", "tangent"):
        for matrix in ([], [[], [], []], [[0, 0], [0]]):
            output.append(
                dict(
                    mode=mode,
                    p=101,
                    m=[1, 99, 1] if mode == "quotient" else [],
                    a=(1,),
                    b=(0, 1),
                    dx=0,
                    dy=0,
                    coefficients=matrix,
                    label=f"{mode}/empty/{matrix}",
                )
            )
            if mode == "tangent":
                output[-1]["a"] = (1, 0)
    for r in output:
        r.update(
            x=0,
            y=0,
            width=max(map(len, r["coefficients"]), default=0),
            coefficientBits=max(
                (abs(c).bit_length() for row in r["coefficients"] for c in row),
                default=0,
            ),
        )
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    pins = [
        "scripts/check_sea_sparse_partials.py",
        *(f"lean/{m}.lean" for m in MODULES),
        "Python/Set8/sea_regular.py",
        "CSharp/Set8/SeaRegular.cs",
    ]
    for name in COMPONENTS:
        path = "docs/benchmarks/" + name
        receipt = json.loads((ROOT / path).read_text(encoding="utf8"))
        assert receipt["passed"]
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
            next(r for r in matrix if r["label"].startswith("q/101/96/dense/0/0")),
            matrix[-1],
        ]
    encoded = [
        r | dict(m=encode(r["m"]), a=encode(r["a"]), b=encode(r["b"])) for r in matrix
    ]
    old_work, old_source = partials.WORK, partials.csharp_source
    partials.WORK, partials.csharp_source = WORK, csharp_source
    try:
        native = partials.native_results(encoded)
    finally:
        partials.WORK, partials.csharp_source = old_work, old_source
    totals = {name: Counter() for name in ("python", "csharp")}
    for request, cs in zip(matrix, native, strict=True):
        py, caches = python_actual(request)
        for host, csharp, actual in (("python", False, py), ("csharp", True, cs)):
            expected, model_cache, counts = model(request, csharp)
            partials.same(actual, expected, (request["label"], host))
            if not csharp:
                assert caches == model_cache, request["label"]
            totals[host].update(counts)
        assert py["value"] == cs["value"]
    assert before == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in pins}, (
        "Sources changed during run"
    )
    if not args.preflight:
        report = dict(
            passed=True,
            pureMathematicsOnly=True,
            cases=len(matrix),
            totals=totals,
            sourceSha256=before,
            sourcesStableDuringRun=True,
            independentRepeatedDerivativeHornerReference=True,
            allOrderedOuterCallsChecked=True,
            pythonReciprocalCacheAfterEveryOuterCallChecked=True,
            componentReceipts=list(COMPONENTS),
            scope="Actual generic sparse partials over quotient arrays and scalar tangent pairs. Every ordered outer call/result and retained Python reciprocal agrees. Repeated differentiation followed by Horner evaluation is independent of the source monomial schedule. Compositional work uses exact quotient component models and proved conservative tangent-body allowances, including zero powers and unused final squares; it is not a native timing or inner-call instrumentation claim. Original-input complete bounds include unreduced falling products and both host guard schedules. Whole target and later Elkies/SEA composition remain open.",
        )
        (ROOT / "docs/benchmarks/sea-sparse-partial-checks.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(
        f"PASS {len(matrix)} sparse-partial cases; {totals['python']['calls']} ordered arithmetic calls per host"
    )


if __name__ == "__main__":
    entrypoint(main)
