"""Source-pinned scalar inverse and exact value/tangent mathematical checks."""

# Literal CSharp observation fragments preserve the source statements.
# ruff: noqa: E501

from __future__ import annotations

import argparse
import ast
import json
import math
import random
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from types import SimpleNamespace
from typing import Generic, TypeVar

import check_sea_elkies_partials as partials
from _common import ROOT, entrypoint

MODULES = (
    "SEAWorkResult",
    "SEAFieldInverseWork",
    "SEAFieldDivisionWork",
    "SEATangentWork",
    "SEATangentSemantics",
    "SEAFieldTangentWork",
    "SEAFieldTangentDomain",
)
HOST_SOURCES = (
    "Python/Set8/number_theory.py",
    "CSharp/Set8/NumberTheory.cs",
    "Python/Set8/sea_proposal.py",
    "CSharp/Set8/SeaProposal.cs",
    "Python/Set8/sea_regular.py",
    "CSharp/Set8/SeaRegular.cs",
)
WORK = ROOT / "outputs/research/sea-field-tangents"


def source(path):
    return (ROOT / path).read_text(encoding="utf8")


@cache
def python_code():
    trees = [ast.parse(source(path)) for path in HOST_SOURCES[::2]]
    wanted = {"inverse", "pow_mod_manual", "Arithmetic", "field_arithmetic", "_jets"}
    nodes = [n for t in trees for n in t.body if getattr(n, "name", None) in wanted]
    inverse = next(n for n in nodes if n.name == "inverse")
    loop = next(n for n in inverse.body if isinstance(n, ast.While))
    observation = ast.Expr(
        ast.Call(
            ast.Name("state", ast.Load()),
            [ast.Name(n, ast.Load()) for n in ("old_r", "r", "old_s", "s")],
            [],
        )
    )
    loop.body.insert(0, observation)
    inverse.body.insert(inverse.body.index(loop) + 1, observation)
    return compile(
        ast.fix_missing_locations(ast.Module(nodes, [])),
        "<literal scalar and tangent mathematical sources>",
        "exec",
        dont_inherit=True,
    )


def python_namespace():
    namespace = dict(
        Callable=Callable,
        dataclass=dataclass,
        Generic=Generic,
        TypeVar=TypeVar,
        T=TypeVar("T"),
        EtaModularRelation=SimpleNamespace,
    )
    exec(python_code(), namespace)
    return namespace


def python_actual(request):
    namespace = python_namespace()
    events, states = [], []
    namespace["state"] = lambda *values: states.append([str(v) for v in values])
    p, a, b, n = request["p"], request["a"], request["b"], request["n"]
    base = namespace["field_arithmetic"](SimpleNamespace(coefficients=()), p)

    def observed(op, function):
        def call(*values):
            args = [str(v) for v in values]
            try:
                value = function(*values)
            except ValueError:
                events.append([op, *args, "reject"])
                raise
            events.append([op, *args, str(value)])
            return value

        return call

    names = ("constant", "add", "sub", "mul", "div", "neg", "power")
    ops = namespace["Arithmetic"](
        (), **{name: observed(name, getattr(base, name)) for name in names}
    )
    try:
        if request["op"] == "inverse":
            result = [namespace["inverse"](a[0], p)]
        elif request["op"] == "divide":
            result = [ops.div(a[0], b[0])]
        else:
            jet = namespace["_jets"](ops)
            if request["op"] == "constant":
                result = jet.constant(n)
            elif request["op"] == "neg":
                result = jet.neg(tuple(a))
            elif request["op"] == "power":
                result = jet.power(tuple(a), n)
            else:
                result = getattr(jet, request["op"])(tuple(a), tuple(b))
        result = [str(v) for v in result]
    except ValueError:
        result = None
    return dict(value=result, events=events, states=states)


def csharp_source():
    number, proposal, regular = (source(HOST_SOURCES[i]) for i in (1, 3, 5))
    mod = partials.block(number, "public static BigInteger Mod(")
    inverse = partials.block(number, "public static BigInteger Inverse(")
    power = partials.block(number, "public static BigInteger PowModManual(")
    inverse = inverse.replace(
        "BigInteger quotient = oldR / r;",
        "Observe.State(oldR, r, oldS, s);\n            BigInteger quotient = oldR / r;",
    )
    inverse = inverse.replace(
        "if (oldR != 1)", "Observe.State(oldR, r, oldS, s);\n        if (oldR != 1)"
    )
    arithmetic = partials.block(proposal, "internal sealed record Arithmetic<T>(")
    field_start = proposal.index(
        "internal static Arithmetic<BigInteger> FieldArithmetic("
    )
    field = proposal[field_start : proposal.index(";", field_start) + 1]
    jet = "internal readonly record struct Jet<T>(T Value, T Tangent);"
    jets = partials.block(
        regular, "private static SeaProposal.Arithmetic<Jet<T>> Jets<T>("
    )
    jets = jets.replace("private static", "internal static", 1)
    return (
        r"""using System.Numerics;
using System.Text.Json;
foreach (string line in ReadLines()) {
    using var document = JsonDocument.Parse(line); var r = document.RootElement;
    string op = r.GetProperty("op").GetString()!;
    BigInteger p = BigInteger.Parse(r.GetProperty("p").GetString()!);
    BigInteger[] a = r.GetProperty("a").EnumerateArray().Select(v => BigInteger.Parse(v.GetString()!)).ToArray();
    BigInteger[] b = r.GetProperty("b").EnumerateArray().Select(v => BigInteger.Parse(v.GetString()!)).ToArray();
    int n = r.GetProperty("n").GetInt32(); Observe.Events.Clear(); Observe.States.Clear();
    var raw = SeaProposal.FieldArithmetic(new EtaModular.Relation([]), p);
    var o = new SeaProposal.Arithmetic<BigInteger>([],
        x => Observe.Call("constant", () => raw.Constant(x), x),
        (x,y) => Observe.Call("add", () => raw.Add(x,y), x,y),
        (x,y) => Observe.Call("sub", () => raw.Sub(x,y), x,y),
        (x,y) => Observe.Call("mul", () => raw.Mul(x,y), x,y),
        (x,y) => Observe.Call("div", () => raw.Div(x,y), x,y),
        x => Observe.Call("neg", () => raw.Neg(x), x),
        (x,k) => Observe.Call("power", () => raw.Power(x,k), x,k));
    string[]? result = null;
    try {
        if (op == "inverse") result = [NumberTheory.Inverse(a[0], p).ToString()];
        else if (op == "divide") result = [o.Div(a[0], b[0]).ToString()];
        else {
            var j = SeaRegular.Jets(o); var x = new SeaRegular.Jet<BigInteger>(a[0],a[1]);
            var y = new SeaRegular.Jet<BigInteger>(b[0],b[1]);
            var z = op switch {
                "constant" => j.Constant(n), "add" => j.Add(x,y), "sub" => j.Sub(x,y),
                "mul" => j.Mul(x,y), "div" => j.Div(x,y), "neg" => j.Neg(x),
                "power" => j.Power(x,n), _ => throw new Exception("Unknown operation") };
            result = [z.Value.ToString(), z.Tangent.ToString()];
        }
    } catch (ArgumentException) { }
    Console.WriteLine(JsonSerializer.Serialize(new {value=result,events=Observe.Events,states=Observe.States}));
}
static IEnumerable<string> ReadLines() { string? line; while ((line=Console.ReadLine()) != null) yield return line; }
static class Observe {
    internal static readonly List<string[]> Events = [];
    internal static readonly List<string[]> States = [];
    internal static void State(params BigInteger[] values) => States.Add(values.Select(v=>v.ToString()).ToArray());
    internal static BigInteger Call(string op, Func<BigInteger> run, params BigInteger[] args) {
        try { BigInteger result=run(); Events.Add([op,..args.Select(v=>v.ToString()),result.ToString()]); return result; }
        catch (ArgumentException) { Events.Add([op,..args.Select(v=>v.ToString()),"reject"]); throw; }
    }
}
static class EtaModular { internal sealed record Relation(BigInteger[][] Coefficients); }
static class NumberTheory {
"""
        + mod
        + "\n"
        + inverse
        + "\n"
        + power
        + r"""
}
static class SeaProposal {
"""
        + arithmetic
        + "\n"
        + field
        + r"""
}
static class SeaRegular {
"""
        + jet
        + "\n"
        + jets
        + "\n}\n"
    )


def inverse_model(value, p, csharp, states):
    charge, normal = partials.charge, partials.normal_cost
    guard = charge(p, 1)
    if p <= 1:
        return None, guard + 3
    old_r, r, old_s, s = value % p, p, 1, 0
    price = guard + normal(csharp, p, value) + 8
    while r:
        states.append([str(v) for v in (old_r, r, old_s, s)])
        q = old_r // r
        price += (
            charge(old_r, r)
            + charge(q, r)
            + charge(old_r, q * r)
            + charge(q, s)
            + charge(old_s, q * s)
            + r.bit_length()
            + 13
        )
        assert max(abs(v) for v in (old_r, r, old_s, s, q, q * r, q * s)) <= p
        old_r, r, old_s, s = r, old_r - q * r, s, old_s - q * s
    states.append([str(v) for v in (old_r, r, old_s, s)])
    price += 1 + charge(old_r, 1) + 4
    result = None
    if old_r == 1:
        result = old_s % p
        price += normal(csharp, p, old_s)
        assert value * result % p == 1
    assert (result is not None) == (math.gcd(value, p) == 1)
    assert price <= inverse_budget(p, abs(value).bit_length())
    return result, price


def inverse_budget(p, input_bits):
    bits = p.bit_length()
    core = (2 * bits + 1) * (6 * (2 * bits + 1) ** 2 + 12) + 1
    return (
        2 * (2 * (bits + 1) + 1) ** 2
        + partials.normal_budget(p, input_bits)
        + core
        + partials.normal_budget(p, bits)
        + 12
    )


def division_budget(p, left_bits, right_bits):
    return (
        inverse_budget(p, right_bits)
        + partials.scalar_budget(p, max(left_bits, p.bit_length()))
        + 4
    )


def jet_budget(request):
    p, n, op = (request[k] for k in ("p", "n", "op"))
    bits = p.bit_length()
    scalar = partials.scalar_budget(p, bits)

    def constant(value):
        return partials.normal_budget(p, abs(value).bit_length()) + 1

    def power(exponent):
        return partials.power_budget(p, bits, exponent.bit_length())

    if op == "constant":
        return constant(n) + constant(0) + 2
    if op in ("add", "sub", "neg"):
        return 2 * scalar + 2
    if op == "mul":
        return 4 * scalar + 4
    if op == "div":
        return 2 * division_budget(p, bits, bits) + 2 * scalar + 4
    assert op == "power"
    tail = constant(n) + power(n - 1) + 2 * scalar + 5 if n else constant(0) + 2
    return power(n) + tail + 2 * (2 * (n.bit_length() + 1) + 1) ** 2 + 3


def expected(request, csharp, totals):
    p, a, b, n, op = (request[k] for k in ("p", "a", "b", "n", "op"))
    events, states = [], []
    price = 0

    def inverse(value):
        nonlocal price
        result, work = inverse_model(value, p, csharp, states)
        price += work
        if result is None:
            raise ValueError
        return result

    def call(op, *args):
        nonlocal price
        try:
            if op == "constant":
                value = args[0] % p
                price += partials.normal_cost(csharp, p, args[0]) + 1
            elif op == "div":
                inv = inverse(args[1])
                raw = args[0] * inv
                value = raw % p
                price += (
                    partials.charge(args[0], inv)
                    + partials.normal_cost(csharp, p, raw)
                    + 7
                )
            elif op == "power":
                value = pow(args[0], args[1], p)
                # The existing manual-power matrix checks each inner round.
                price += partials.power_budget(
                    p, abs(args[0]).bit_length(), args[1].bit_length()
                )
            else:
                raw = {
                    "add": lambda: args[0] + args[1],
                    "sub": lambda: args[0] - args[1],
                    "mul": lambda: args[0] * args[1],
                    "neg": lambda: -args[0],
                }[op]()
                value = raw % p
                right = 0 if op == "neg" else args[1]
                price += (
                    partials.charge(args[0], right)
                    + partials.normal_cost(csharp, p, raw)
                    + 3
                )
        except ValueError:
            if op == "div":
                price += 2
            events.append([op, *map(str, args), "reject"])
            raise
        events.append([op, *map(str, args), str(value)])
        return value

    try:
        if op == "inverse":
            result = [inverse(a[0])]
        elif op == "divide":
            result = [call("div", a[0], b[0])]
        elif op == "constant":
            result = [call("constant", n), call("constant", 0)]
        elif op in ("add", "sub"):
            result = [call(op, a[0], b[0]), call(op, a[1], b[1])]
        elif op == "neg":
            result = [call("neg", a[0]), call("neg", a[1])]
        elif op == "mul":
            result = [
                call("mul", a[0], b[0]),
                call("add", call("mul", a[1], b[0]), call("mul", a[0], b[1])),
            ]
        elif op == "div":
            value = call("div", a[0], b[0])
            result = [
                value,
                call("div", call("sub", a[1], call("mul", value, b[1])), b[0]),
            ]
        elif op == "power":
            value = call("power", a[0], n)
            tangent = (
                call(
                    "mul",
                    call("mul", call("constant", n), call("power", a[0], n - 1)),
                    a[1],
                )
                if n
                else call("constant", 0)
            )
            result = [value, tangent]
        else:
            raise AssertionError(op)
        result = [str(v) for v in result]
    except ValueError:
        result = None
    if op == "inverse":
        allowance = inverse_budget(p, abs(a[0]).bit_length())
    elif op == "divide":
        allowance = division_budget(p, abs(a[0]).bit_length(), abs(b[0]).bit_length())
    else:
        # One once-only bind per attempted base operation, even on failure.
        price += len(events)
        if op == "power":
            price += partials.charge(n, 0) + (partials.charge(n, 1) if n else 0) + 3
        allowance = jet_budget(request)
    assert price <= allowance, (request, csharp, price, allowance)
    totals.update(
        calls=1,
        rejected=int(result is None),
        baseCalls=len(events),
        euclideanStates=len(states),
        inverseAttempts=int(op == "inverse") + sum(e[0] == "div" for e in events),
        chargedWorkOrPowerAllowance=price,
        originalInputAllowance=allowance,
    )
    return dict(value=result, events=events, states=states)


def cases():
    rng = random.Random(0x5EA350)
    requests = []
    for p in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 15, 16, 17, 25, 31, 101, 257, 65537):
        values = (0, 1, -1, p, -p, p + 1, -p - 1, (1 << 501) + 73, -(1 << 1001) + 51)
        for i, value in enumerate(values):
            for op in ("inverse", "divide"):
                requests.append(
                    dict(p=p, a=[values[-1 - i], 0], b=[value, 0], n=0, op=op)
                )
        if p == 0:
            continue
        for i in range(40):
            a, b = ([rng.randrange(p), rng.randrange(p)] for _ in range(2))
            for op in ("constant", "add", "sub", "mul", "div", "neg", "power"):
                requests.append(
                    dict(p=p, a=a, b=b, n=(0, 1, 2, 3, 15, 32, 65537)[i % 7], op=op)
                )
    return requests


def reference(request):
    p, a, b, n, op = (request[k] for k in ("p", "a", "b", "n", "op"))
    if op in ("inverse", "divide", "div"):
        denominator = a[0] if op == "inverse" else b[0]
        if p <= 1 or math.gcd(denominator, p) != 1:
            return None
        inverse = pow(denominator, -1, p)
        if op == "inverse":
            result = [inverse]
        elif op == "divide":
            result = [a[0] * inverse % p]
        else:
            result = [a[0] * inverse % p, (a[1] * b[0] - a[0] * b[1]) * inverse**2 % p]
    elif op == "constant":
        result = [n % p, 0]
    elif op == "add":
        result = [(a[0] + b[0]) % p, (a[1] + b[1]) % p]
    elif op == "sub":
        result = [(a[0] - b[0]) % p, (a[1] - b[1]) % p]
    elif op == "mul":
        result = [a[0] * b[0] % p, (a[1] * b[0] + a[0] * b[1]) % p]
    elif op == "neg":
        result = [-a[0] % p, -a[1] % p]
    else:
        assert op == "power"
        result = [pow(a[0], n, p), n * pow(a[0], n - 1, p) * a[1] % p if n else 0]
    return list(map(str, result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    component_name = "docs/benchmarks/sea-elkies-partial-checks.json"
    component = json.loads((ROOT / component_name).read_text(encoding="utf8"))
    assert component["passed"] and component["callsPerHost"] == 2888
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == expected_hash
        for name, expected_hash in component["sourceSha256"].items()
    )
    pins = (
        *HOST_SOURCES,
        "scripts/check_sea_field_tangents.py",
        "scripts/check_sea_elkies_partials.py",
        *(f"lean/{m}.lean" for m in MODULES),
        *component["sourceSha256"],
        component_name,
    )
    pins = tuple(dict.fromkeys(pins))
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in pins}
    requests = cases()
    if args.preflight:
        requests = (
            requests[:6]
            + [
                r
                for r in requests
                if r["p"] == 101 and r["op"] not in ("inverse", "divide")
            ][:14]
        )
    # Reuse only the isolated .NET build harness, not its case encoder.
    original_source, original_work = partials.csharp_source, partials.WORK
    partials.csharp_source = csharp_source
    partials.WORK = WORK
    encoded = []
    for r in requests:
        encoded.append(
            r
            | dict(
                p=str(r["p"]),
                a=list(map(str, r["a"])),
                b=list(map(str, r["b"])),
                x=0,
                y=0,
                coefficients=[],
            )
        )
    try:
        native = partials.native_results(encoded)
    finally:
        partials.csharp_source, partials.WORK = original_source, original_work
    totals = {"python": Counter(), "csharp": Counter()}
    for i, (r, cs) in enumerate(zip(requests, native, strict=True)):
        py = python_actual(r)
        for host, actual, flag in (("python", py, False), ("csharp", cs, True)):
            partials.same(
                actual, expected(r, flag, totals[host]), (i, host, r["op"], r["p"])
            )
        assert py == cs, (i, r)
        assert py["value"] == reference(r), (i, r, "independent derivative reference")
    assert before == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in pins
    }, "Source changed during native checks"
    if not args.preflight:
        report = dict(
            passed=True,
            pureMathematicsOnly=True,
            callsPerHost=len(requests),
            totals=totals,
            sourceSha256=before,
            sourcesStableDuringRun=True,
            independentClosedFormReference=True,
            manualPowerComponentReceipt=component_name,
            manualPowerComponentCallsPerHost=component["callsPerHost"],
            scope="Scalar signed manual inverse and division, including rejected moduli/nonunits; literal cached tangent bodies and every ordered base call, with all Euclidean states. Manual-power interior supplied by the separately source-pinned scalar-partial receipt. This does not close target construction or quotient-polynomial body costs.",
        )
        (ROOT / "docs/benchmarks/sea-field-tangent-checks.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(requests)} scalar/tangent mathematical calls per host")


if __name__ == "__main__":
    entrypoint(main)
