"""Observe literal eta/E4/substitution/j seeds and their derived arithmetic.

Independent finite Euler products, divisor sums and dense formal-series
operations check all outputs. Only pure mathematical constructors run.
"""

# Preserve readable literal native statements.
# ruff: noqa: E501
from __future__ import annotations

import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from functools import lru_cache
from hashlib import sha256

import check_sea_series_arithmetic as primitives
import check_sea_series_loops as loops
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command

from Python.Set8 import eta_modular

MODULES = (
    "SEAEtaEulerBounds",
    "SEAEtaEulerWork",
    "SEAEtaSubstituteWork",
    "SEASeriesUnitConstants",
    "SEAEtaE4Schedule",
    "SEAEtaE4Values",
    "SEAEtaE4Work",
    "SEAEtaJUnitWork",
    "SEAEtaJUnitSemantics",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_eta_seeds.py",)
        + loops.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def replace_once(source, before, after):
    assert source.count(before) == 1, before
    return source.replace(before, after)


def harness(work):
    project, config = loops.harness(work)
    original = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    eta = method(original, "    private static BigInteger[] EtaUnit(")
    eta = eta.replace("private static", "internal static", 1)
    eta = replace_once(
        eta,
        "k * (3 * k - 1) / 2 < precision",
        "Observe.EtaGuard(k,precision,k * (3 * k - 1) / 2)",
    )
    eta = replace_once(
        eta, "if (exponent < precision)", "if (Observe.EtaTest(k,exponent,precision))"
    )
    statement = "result[(int)exponent] = (k & 1) != 0 ? -1 : 1;"
    eta = replace_once(
        eta,
        statement,
        'Observe.Add("eta_write",k,exponent,(k & 1) != 0 ? -1 : 1); ' + statement,
    )
    # Keep the observation and assignment under the original inner guard.
    eta = eta.replace(
        "if (Observe.EtaTest(k,exponent,precision)) Observe.Add",
        "if (Observe.EtaTest(k,exponent,precision)) { Observe.Add",
    )
    eta = replace_once(eta, statement, statement + " }")
    sub = method(original, "    private static BigInteger[] Substitute(").replace(
        "private static", "internal static", 1
    )
    sub = replace_once(sub, "n < precision", "Observe.SubGuard(n,degree,precision)")
    sub = replace_once(
        sub, "value[n / degree]", "Observe.SubRead(value[n / degree],n,n / degree)"
    )
    j = method(original, "    private static BigInteger[] JUnit(").replace(
        "private static", "internal static", 1
    )
    j = replace_once(j, "divisor < precision", "Observe.E4Outer(divisor,precision)")
    j = replace_once(j, "n < precision", "Observe.E4Inner(divisor,n,precision)")
    statement = "e4[n] += 240 * (BigInteger)divisor * divisor * divisor;"
    j = replace_once(
        j,
        statement,
        '{ Observe.Add("e4_add",divisor,n,e4[n],240*(BigInteger)divisor*divisor*divisor); '
        + statement
        + " }",
    )
    e4 = (
        "    internal static BigInteger[] E4(int precision) {\n"
        + j[j.index("        var e4") : j.index("        BigInteger[] eta24")]
        + "        return e4;\n    }\n"
    )
    path = work / "Program.cs"
    source = path.read_text(encoding="utf8")
    marker = "\n}\n\nstatic class Observe {"
    source = replace_once(
        source, marker, "\n" + eta + "\n" + sub + "\n" + j + "\n" + e4 + marker
    )
    helpers = """
  internal static bool EtaGuard(long k,int p,long lower) {Add("eta_guard",k,p,lower);return lower<p;}
  internal static bool EtaTest(long k,long exponent,int p) {Add("eta_test",k,exponent,p);return exponent<p;}
  internal static bool SubGuard(int n,int d,int p) {Add("sub_guard",n,d,p);return n<p;}
  internal static BigInteger SubRead(BigInteger value,int n,int index) {Add("sub_read",n,index,value);return value;}
  internal static bool E4Outer(int d,int p) {if(d<p)Add("e4_divisor",d,p);else Add("e4_stop",d);return d<p;}
  internal static bool E4Inner(int d,int n,int p) {if(n<p)Add("e4_index",d,n,p);else Add("e4_exit",d,n,p);return n<p;}
"""
    source = replace_once(
        source, "  internal static void Add(", helpers + "  internal static void Add("
    )
    source = (
        source[: source.index("static class Program {")]
        + """
static class Program {
  static void Main(string[] args) {
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var row in document.RootElement.EnumerateArray()) {
      Observe.Events.Clear();
      int p=row.GetProperty("precision").GetInt32();
      BigInteger? modulus=row.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(row.GetProperty("modulus").GetString()!);
      BigInteger[] answer=row.GetProperty("op").GetString() switch {
        "eta"=>NativeSeries.EtaUnit(p),
        "e4"=>NativeSeries.E4(p),
        "substitute"=>NativeSeries.Substitute(row.GetProperty("input").EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray(),row.GetProperty("degree").GetInt32(),p),
        "j"=>NativeSeries.JUnit(new NativeSeries.SeriesRing(modulus),p),
        _=>throw new InvalidOperationException()
      };
      replies.Add(new{values=answer.Select(x=>x.ToString()).ToArray(),events=Observe.Events.ToArray()});
    }
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    )
    path.write_text(source, encoding="utf8", newline="\n")
    return project, config


def python_functions():
    cls, events, partials = primitives.python_class()

    def observe(kind, *values):
        events.append(dict(kind=kind, values=list(map(str, values))))

    def eta_guard(k, p, lower):
        observe("eta_guard", k, p, lower)
        return lower < p

    def eta_test(k, exponent, p):
        observe("eta_test", k, exponent, p)
        return exponent < p

    def sub_scan(p, degree):
        for n in range(p):
            observe("sub_scan", n, degree, p)
            yield n
        observe("sub_stop", p, degree)

    def sub_read(value, n, index):
        observe("sub_read", n, index, value)
        return value

    def e4_divisors(p):
        for d in range(1, p):
            observe("e4_divisor", d, p)
            yield d
        observe("e4_stop", p)

    def e4_indices(d, p):
        last = None
        for n in range(d, p, d):
            observe("e4_index", d, n, p)
            last = n
            yield n
        observe("e4_exit", d, d if last is None else last + d, p)

    multiply = cls.multiply

    def observed_multiply(self, left, right, precision):
        events.append(
            dict(
                kind="call",
                left=list(map(str, left)),
                right=list(map(str, right)),
                precision=precision,
            )
        )
        return multiply(self, left, right, precision)

    cls.multiply = observed_multiply
    eta = inspect.getsource(eta_modular._eta_unit)
    eta = replace_once(
        eta,
        "k * (3 * k - 1) // 2 < precision",
        "eta_guard(k, precision, k * (3 * k - 1) // 2)",
    )
    eta = replace_once(
        eta, "if exponent < precision:", "if eta_test(k, exponent, precision):"
    )
    statement = "result[exponent] = -1 if k & 1 else 1"
    eta = replace_once(
        eta,
        statement,
        'observe("eta_write", k, exponent, -1 if k & 1 else 1)\n                '
        + statement,
    )
    sub = inspect.getsource(eta_modular._substitute)
    sub = replace_once(sub, "range(precision)", "sub_scan(precision, degree)")
    sub = replace_once(
        sub, "value[n // degree]", "sub_read(value[n // degree], n, n // degree)"
    )
    j = inspect.getsource(eta_modular._j_unit)
    j = replace_once(j, "range(1, precision)", "e4_divisors(precision)")
    j = replace_once(
        j, "range(divisor, precision, divisor)", "e4_indices(divisor, precision)"
    )
    statement = "e4[n] += 240 * divisor**3"
    j = replace_once(
        j,
        statement,
        'observe("e4_add", divisor, n, e4[n], 240 * divisor**3)\n            '
        + statement,
    )
    e4 = (
        "def e4_seed(precision):\n"
        + j[j.index("    e4 =") : j.index("    eta24 =")]
        + "    return e4\n"
    )
    namespace = dict(
        _SeriesRing=cls,
        observe=observe,
        eta_guard=eta_guard,
        eta_test=eta_test,
        sub_scan=sub_scan,
        sub_read=sub_read,
        e4_divisors=e4_divisors,
        e4_indices=e4_indices,
    )
    exec(
        compile(
            eta + "\n" + sub + "\n" + e4 + "\n" + j,
            "<observed literal eta seeds>",
            "exec",
        ),
        namespace,
    )
    return cls, namespace, events, partials


def event(kind, *values):
    return dict(kind=kind, values=list(map(str, values)))


def exponent_cost(k, upper=False):
    operand = 3 * k + (1 if upper else -1)
    return charge(3, k) + charge(3 * k, 1) + charge(k, operand) + charge(k * operand, 2)


def eta_model(p):
    assert p > 0
    values, trace, price, k, writes = [1] + [0] * (p - 1), [], p + 5, 1, 0
    while True:
        lower = k * (3 * k - 1) // 2
        trace.append(event("eta_guard", k, p, lower))
        price += exponent_cost(k) + charge(lower, p) + 3
        assert k * (3 * k + 1) <= 10 * p
        if lower >= p:
            break
        price += exponent_cost(k) + exponent_cost(k, True) + charge(k, 1) + 8
        for exponent in (lower, k * (3 * k + 1) // 2):
            trace.append(event("eta_test", k, exponent, p))
            price += charge(exponent, p) + 2
            if exponent < p:
                sign = -1 if k % 2 else 1
                trace.append(event("eta_write", k, exponent, sign))
                values[exponent] = sign
                writes += 1
                price += charge(k, 2) + exponent.bit_length() + 3
        k += 1
    rounds = k - 1
    assert rounds**2 < p and k * k <= 3 * p and rounds <= writes <= 2 * rounds
    bits = (10 * p + 1).bit_length()
    allowance = p + 5 + (rounds + 1) * (20 * (2 * bits + 1) ** 2 + 2 * bits + 32)
    assert price <= allowance and all(abs(x) <= 1 for x in values)
    return (
        values,
        trace,
        price,
        allowance,
        dict(etaCalls=1, etaRounds=rounds, etaGuards=k, etaWrites=writes),
    )


def substitution_model(values, degree, p, csharp):
    assert degree > 0 and len(values) >= p and p > 0
    h, bits = (
        max((abs(x).bit_length() for x in values), default=0),
        (p + degree + 1).bit_length(),
    )
    trace, result, price = [], [0] * p, p + 5
    if csharp:
        n = 0
        while True:
            trace.append(event("sub_guard", n, degree, p))
            if n >= p:
                price += charge(n, p) + 1
                break
            index = n // degree
            trace.append(event("sub_read", n, index, values[index]))
            result[n] = values[index]
            price += (
                charge(n, p)
                + 2 * charge(n, degree)
                + abs(values[index]).bit_length()
                + n.bit_length()
                + 7
            )
            n += degree
        visits = (p - 1) // degree + 1
        assert n == visits * degree and p <= n < p + degree
        if p % degree == 0:
            assert n == p
    else:
        visits = p
        for n in range(p):
            trace.append(event("sub_scan", n, degree, p))
            price += charge(n, degree) + charge(n % degree, 0) + charge(n, 1) + 3
            if n % degree == 0:
                index = n // degree
                trace.append(event("sub_read", n, index, values[index]))
                result[n] = values[index]
                price += (
                    charge(n, degree)
                    + abs(values[index]).bit_length()
                    + n.bit_length()
                    + 4
                )
        trace.append(event("sub_stop", p, degree))
        price += 1
    allowance = p + 5 + (p + 1) * (5 * (2 * bits + 1) ** 2 + h + bits + 12)
    assert price <= allowance and all(abs(x).bit_length() <= h for x in result)
    return (
        result,
        trace,
        price,
        allowance,
        dict(
            substitutionCalls=1,
            substitutionVisits=visits,
            substitutionReads=sum(n % degree == 0 for n in range(p)),
        ),
    )


def e4_model(p, csharp):
    assert p > 0
    cap = 240 * p**4 + 1
    scalar_bits = (240).bit_length() + 3 * p.bit_length()
    bits = cap.bit_length() + scalar_bits + (2 * p + 1).bit_length()
    unit = (2 * bits + 1) ** 2
    values, trace, price, updates = [1] + [0] * (p - 1), [], p + 5, 0
    for d in range(1, p):
        trace.append(event("e4_divisor", d, p))
        delta = 240 * d * d * d
        for n in range(d, p, d):
            trace.extend(
                (event("e4_index", d, n, p), event("e4_add", d, n, values[n], delta))
            )
            assert values[n] == sum(240 * j**3 for j in range(1, d) if n % j == 0)
            assert 0 <= values[n] <= cap and 0 <= values[n] + delta <= cap
            scalar = (
                charge(240, d) + charge(240 * d, d) + charge(240 * d * d, d)
                if csharp
                else charge(d, d) + charge(d * d, d) + charge(240, d * d * d)
            )
            price += (
                scalar
                + charge(values[n], delta)
                + charge(n, p)
                + charge(n, d)
                + n.bit_length()
                + 9
            )
            values[n] += delta
            updates += 1
        last = ((p - 1) // d + 1) * d
        trace.append(event("e4_exit", d, last, p))
        assert p <= last < p + d
        price += charge(d, p) + charge(last, p) + charge(d, 1) + d.bit_length() + 8
        if not csharp:
            price += charge(p - 1, d) + 3
    trace.append(event("e4_stop", p))
    price += charge(p, p) + 1
    allowance = (
        p + 5 + p * p * (6 * unit + bits + 9) + p * (4 * unit + bits + 11) + unit + 1
    )
    assert (
        price <= allowance
        and updates == sum((p - 1) // d for d in range(1, p))
        and updates <= p * p
    )
    return (
        values,
        trace,
        price,
        allowance,
        dict(
            e4Calls=1,
            e4Updates=updates,
            maximumE4Bits=max(x.bit_length() for x in values),
        ),
    )


def inverse_budget(modulus, h, p):
    filled = (h + 1) * p + 1 if modulus is None else modulus.bit_length()
    width = h + filled + p.bit_length()
    step = (
        p * (4 * (2 * width + 1) ** 2 + 12)
        + loops.reduction_budget(modulus, width)
        + width
        + p
        + 7
    )
    return (h + 2) ** 2 + 6 + p + 7 + (p - 1) * (step + 3) + 1


def power_height(modulus, p, h, exponent):
    height = max(h, 1, 0 if modulus is None else modulus.bit_length())
    for _ in range(exponent.bit_length()):
        height = loops.next_height(modulus, p, height)
    return height


def j_model(p, modulus, csharp):
    e4, trace, e4_price, e4_allowance, counts = e4_model(p, csharp)
    eta, eta_trace, eta_price, eta_allowance, eta_counts = eta_model(p)
    trace += eta_trace
    stats = Counter(counts)
    stats.update(eta_counts)
    powered, power_trace, power_price, _, _ = loops.power_model(
        eta, p, 24, modulus, csharp
    )
    cubed, cube_trace, cube_price, _, _ = loops.power_model(e4, p, 3, modulus, csharp)
    assert powered[0] == cubed[0] == 1
    inverted, inverse_trace, inverse_price, _, inverse_products = loops.inverse_model(
        powered, p, modulus, csharp
    )
    assert inverted is not None and inverted[0] == 1
    answer, final_price, _, _, _ = primitives.products_model(
        cubed, inverted, p, modulus, csharp
    )
    final_trace = [
        dict(
            kind="call",
            left=list(map(str, cubed)),
            right=list(map(str, inverted)),
            precision=p,
        )
    ]
    final_trace += loops.source_product_events(cubed, inverted, p)
    trace += power_trace + cube_trace + inverse_trace + final_trace
    price = (
        e4_price
        + eta_price
        + power_price
        + cube_price
        + inverse_price
        + final_price
        + 7
    )
    cap_bits = (240 * p**4 + 1).bit_length()
    eta_bits, cube_bits = (
        power_height(modulus, p, 1, 24),
        power_height(modulus, p, cap_bits, 3),
    )
    inverse_bits = (eta_bits + 1) * p + 1 if modulus is None else modulus.bit_length()
    power_seed = max(1, 0 if modulus is None else modulus.bit_length())
    cube_seed = max(cap_bits, 1, 0 if modulus is None else modulus.bit_length())
    allowance = (
        e4_allowance
        + eta_allowance
        + p
        + 7
        + loops.power_budget(modulus, p, 24, power_seed)
        + p
        + 7
        + loops.power_budget(modulus, p, 3, cube_seed)
        + inverse_budget(modulus, eta_bits, p)
        + loops.product_budget(modulus, cube_bits, inverse_bits, p)
        + 7
    )
    assert inverse_price <= inverse_budget(modulus, eta_bits, p)
    assert final_price <= loops.product_budget(modulus, cube_bits, inverse_bits, p)
    assert price <= allowance and answer[0] == 1
    assert sum(item["kind"] == "call" for item in trace) == 10
    stats.update(
        jCalls=1,
        jPowerCalls=2,
        jMultiplyCalls=10,
        jInverseProducts=inverse_products,
        maximumJBits=max(abs(x).bit_length() for x in answer),
    )
    return answer, trace, price, allowance, stats


@lru_cache
def euler_reference(p):
    # Independent finite product, with descending updates rather than pentagonal indices.
    values = [1] + [0] * (p - 1)
    for degree in range(1, p):
        for n in range(p - 1, degree - 1, -1):
            values[n] -= values[n - degree]
    return tuple(values)


def dense_product(left, right, p):
    return [
        sum(
            (left[i] if i < len(left) else 0)
            * (right[n - i] if n - i < len(right) else 0)
            for i in range(n + 1)
        )
        for n in range(p)
    ]


def repeated_power(values, exponent, p):
    answer = [1] + [0] * (p - 1)
    for _ in range(exponent):
        answer = dense_product(answer, values, p)
    return answer


@lru_cache
def e4_reference(p):
    return tuple(
        [1]
        + [
            240 * sum(d * d * d for d in range(1, n + 1) if n % d == 0)
            for n in range(1, p)
        ]
    )


@lru_cache
def j_reference(p):
    eta24 = repeated_power(euler_reference(p), 24, p)
    cube = repeated_power(e4_reference(p), 3, p)
    inverse = [1]
    for n in range(1, p):
        inverse.append(-sum(eta24[i] * inverse[n - i] for i in range(1, n + 1)))
    answer = dense_product(cube, inverse, p)
    assert dense_product(answer, eta24, p) == cube
    return tuple(answer)


def cases():
    rows = []

    def add(op, p, modulus=None, **extra):
        rows.append(
            dict(
                op=op,
                precision=p,
                modulus=None if modulus is None else str(modulus),
                **extra,
            )
        )

    for p in [*range(1, 41), 48, 64, 96, 128, 257]:
        add("eta", p)
    for p in [*range(1, 33), 48, 64, 96, 128]:
        add("e4", p)
    for p in [1, 2, 3, 7, 16, 31, 64]:
        for degree in sorted({1, 2, 3, 5, 17, p, p + 1}):
            for values in (
                [0] * p,
                [(-1) ** i * (i + 1) for i in range(p)],
                [(-1) ** i * (2**256 + i) for i in range(p)],
            ):
                add("substitute", p, degree=degree, input=list(map(str, values)))
    add("substitute", 1, degree=2**31 - 1, input=[str(2**1024 + 1)])
    for p in [1, 2, 3, 4, 5, 8, 12, 16, 24]:
        for modulus in [None, 2, 4, 6, 17, 101, 2**127 - 1]:
            add("j", p, modulus)
    for p, modulus in [(64, None), (64, 2**127 - 1), (96, None)]:
        add("j", p, modulus)
    return rows


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/sea-eta-seeds"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    rows = cases()
    inputs, outputs = work / "cases.json", work / "replies.json"
    inputs.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    native = json.loads(outputs.read_text(encoding="utf8"))
    cls, functions, events, partials = python_functions()
    totals = {host: Counter() for host in ("python", "csharp")}
    replay = []
    for row, cs in zip(rows, native, strict=True):
        events.clear()
        partials.clear()
        p, op = row["precision"], row["op"]
        modulus = None if row["modulus"] is None else int(row["modulus"])
        if op == "eta":
            values = functions["_eta_unit"](p)
            reference = euler_reference(p)
        elif op == "e4":
            values = functions["e4_seed"](p)
            reference = e4_reference(p)
        elif op == "substitute":
            original = list(map(int, row["input"]))
            values = functions["_substitute"](original, row["degree"], p)
            reference = [
                original[n // row["degree"]] if n % row["degree"] == 0 else 0
                for n in range(p)
            ]
        else:
            values = functions["_j_unit"](cls(modulus), p)
            reference = [x if modulus is None else x % modulus for x in j_reference(p)]
        py = dict(values=list(map(str, values)), events=events.copy())
        assert py["values"] == cs["values"] == list(map(str, reference)), row
        for host, reply in (("python", py), ("csharp", cs)):
            csharp = host == "csharp"
            if op == "eta":
                answer, trace, price, allowance, stats = eta_model(p)
            elif op == "e4":
                answer, trace, price, allowance, stats = e4_model(p, csharp)
            elif op == "substitute":
                answer, trace, price, allowance, stats = substitution_model(
                    original, row["degree"], p, csharp
                )
            else:
                answer, trace, price, allowance, stats = j_model(p, modulus, csharp)
            assert reply == dict(values=list(map(str, answer)), events=trace), (
                host,
                row,
                "ordered observations",
            )
            stats = Counter(stats)
            for key in tuple(stats):
                if key.startswith("maximum"):
                    totals[host][key] = max(totals[host][key], stats.pop(key))
            totals[host].update(stats)
            totals[host].update(
                generatedWork=price,
                budgetAllowance=allowance,
                boundaryCalls=1,
                independentReferences=1,
            )
        replay.append([row, py, cs])
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES
    }
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(rows),
        totals=totals,
        sourceSha256=pins,
        replaySha256=sha256(
            json.dumps(replay, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        scope="Literal pentagonal Euler, divisor-sum E4, distinct Python/CSharp substitution schedules and complete normalized j-unit constructors. Ordered guards, writes, every E4 accumulator, multiply inputs, scalar products and inverse products match generated reports. Positive source precisions/degrees, full-prefix substitution inputs and prime/composite coefficient rings are covered. Original-input budgets retain failed/final guards, unused advances, repeated exponent evaluation, raw signed/integer arithmetic and all j-unit subcalls. Independent finite Euler products, divisor sums, dense repeated powers/inversion and quotient residuals check every output. No generator/Newton/Elkies/Atkin/controller, compiler/ABI or probabilistic claim.",
    )
    destination = ROOT / "docs/benchmarks/sea-eta-seed-checks.json"
    previous = (
        json.loads(destination.read_text(encoding="utf8"))
        if destination.exists()
        else {}
    )
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        destination.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(rows)} eta/E4/substitution/j boundary calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
