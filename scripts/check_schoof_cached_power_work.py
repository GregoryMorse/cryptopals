"""Exact native cached polynomial powers, signed operands and complete work."""

# Preserve extracted native source statements in the isolated offline harness.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import random
import textwrap
import types
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_euclid_work import budgets, norm_cost, trim_checks
from check_schoof_fast_reducer_work import (
    fast_budget,
    fast_model,
    instrument_fast,
    normalize,
    product_model,
)
from check_schoof_fast_reducer_work import harness as fast_harness
from check_schoof_newton_cache_work import command, event
from check_schoof_newton_cache_work import instrument_python as instrument_cache
from check_schoof_quotient_work import charge, source_slice
from check_schoof_quotient_work import model as reduction_model

from Python.Set8.schoof import _PolynomialQuotient

MODULES = (
    "SchoofSignedProductWork",
    "SchoofBinaryPowerWork",
    "SchoofModularProductWork",
    "SchoofCachedPowerWork",
)
SOURCES = (
    "scripts/check_schoof_cached_power_work.py",
    "scripts/check_schoof_fast_reducer_work.py",
    "scripts/check_schoof_newton_cache_work.py",
    "scripts/check_schoof_euclid_work.py",
    "scripts/check_schoof_karatsuba_work.py",
    "scripts/check_schoof_quotient_work.py",
    "Python/Set8/schoof.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
) + tuple(f"lean/{m}.lean" for m in MODULES)


def dispatch_budget(height, input_height, count, degree, limit):
    if degree >= 96:
        return fast_budget(height, input_height, count, limit) + 1
    row = (2 * height + 1) ** 2 + 2 * (3 * height + 1) ** 2 + 7
    school = (
        count * ((input_height + height + 1) ** 2 + 2)
        + max(0, count - degree) * (degree * row + 4)
        + count
        + degree * ((2 * height + 1) ** 2 + 3)
        + 5
    )
    return school + count + degree + 4


def mul_budget(height, degree, width):
    B = 5 * width.bit_length() + 2 * height + 4
    return (
        budgets(height, width)[0]
        + dispatch_budget(height, B, 2 * width, degree, 2 * width)
        + 2
    )


def school_model(p, m, source, csharp):
    result, tracker = reduction_model(p, m, source, False, csharp)
    values = list(normalize(p, source) if csharp else (x % p for x in source))
    degree = len(m) - 1
    for index in reversed(range(degree, len(values))):
        lead = values[index]
        if lead:
            for offset, coefficient in enumerate(m[:-1]):
                values[index - degree + offset] = (
                    values[index - degree + offset] - lead * coefficient
                ) % p
    low = tuple(values[:degree])
    out = normalize(p, low)
    assert list(map(str, out)) == result
    prep = norm_cost(p, source) + (
        trim_checks(tuple(x % p for x in source)) if csharp else 0
    )
    finish = (norm_cost(p, low) if csharp else 0) + trim_checks(low)
    return out, prep + tracker.cost + finish


def multiply_model(p, m, left, right, cache, csharp, height, width):
    assert len(left) <= width and len(right) <= width and len(cache) <= 2 * width
    assert all(abs(x).bit_length() <= height for x in left + right)
    product, work, _ = product_model(p, left, right, csharp)
    events = [
        event("mul-left", left),
        event("mul-right", right),
        event("mul-input", product),
    ]
    if len(m) - 1 >= 96:
        out, cache, more, reduction = fast_model(p, m, product, cache, csharp)
        events += more
        reduction += 1
    else:
        out, reduction = school_model(p, m, product, csharp)
        reduction += len(product) + len(m) - 1 + 4
    work += reduction + 2
    events.append(event("mul-value", out))
    assert len(out) <= len(m) - 1 and len(cache) <= 2 * width
    assert work <= mul_budget(height, len(m) - 1, width)
    return out, cache, events, work


def bit_cost(exponent):
    return (
        charge(exponent, 0)
        + charge(exponent, 2)
        + charge(exponent, 1)
        + exponent.bit_length()
        + 6
    )


def bit_budget(bits):
    return (bits + 1) ** 2 + (bits + 3) ** 2 + (bits + 2) ** 2 + bits + 6


def power_model(p, m, value, exponent, cache, csharp, height, width):
    if exponent < 0:
        return (), cache, [], 0, 0, 0
    original = exponent
    acc = (1,)
    events = [event("pow-initial", acc)]
    calls = rounds = 0
    work = 1
    while exponent:
        rounds += 1
        work += bit_cost(exponent)
        assert bit_cost(exponent) <= bit_budget(original.bit_length())
        events.append(event("pow-exponent", (exponent,)))
        if exponent & 1:
            acc, cache, more, cost = multiply_model(
                p, m, acc, value, cache, csharp, height, width
            )
            calls += 1
            work += cost
            events += more + [event("pow-acc", acc)]
        value, cache, more, cost = multiply_model(
            p, m, value, value, cache, csharp, height, width
        )
        calls += 1
        work += cost
        events += more + [event("pow-base", value)]
        exponent >>= 1
        events.append(event("pow-shift", (exponent,)))
    assert rounds == original.bit_length() and calls == rounds + original.bit_count()
    work += charge(original, 0) + 2
    bound = (
        original.bit_length()
        * (
            2 * mul_budget(height, len(m) - 1, width)
            + bit_budget(original.bit_length())
        )
        + (original.bit_length() + 1) ** 2
        + 3
    )
    assert work <= bound
    return acc, cache, events, work, rounds, calls


def reference(p, m, value, exponent):
    def mul(left, right):
        if not left or not right:
            return ()
        values = [0] * (len(left) + len(right) - 1)
        for i, x in enumerate(left):
            for j, y in enumerate(right):
                values[i + j] += x * y
        values = list(normalize(p, values))
        while len(values) >= len(m):
            lead = values[-1]
            offset = len(values) - len(m)
            for i, x in enumerate(m):
                values[offset + i] = (values[offset + i] - lead * x) % p
            while values and not values[-1]:
                values.pop()
        return tuple(values)

    out = (1,)
    while exponent:
        if exponent & 1:
            out = mul(out, value)
        value = mul(value, value)
        exponent >>= 1
    return out


class PowerObserve(ast.NodeTransformer):
    def __init__(self):
        self.sites = []

    def callback(self, kind, value):
        return ast.Expr(
            ast.Call(ast.Name("_observe", ast.Load()), [ast.Constant(kind), value], [])
        )

    def visit_Assign(self, node):
        self.generic_visit(node)
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in {"result", "value"}
        ):
            name = node.targets[0].id
            self.sites.append(name)
            kind = (
                "pow-initial"
                if name == "result" and isinstance(node.value, ast.Tuple)
                else ("pow-acc" if name == "result" else "pow-base")
            )
            return [node, self.callback(kind, ast.Name(name, ast.Load()))]
        return node

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        assert (
            isinstance(node.target, ast.Name)
            and node.target.id == "exponent"
            and isinstance(node.op, ast.RShift)
        )
        self.sites.append("exponent")
        return [
            node,
            self.callback(
                "pow-shift", ast.Tuple([ast.Name("exponent", ast.Load())], ast.Load())
            ),
        ]

    def visit_While(self, node):
        self.generic_visit(node)
        node.body.insert(
            0,
            self.callback(
                "pow-exponent",
                ast.Tuple([ast.Name("exponent", ast.Load())], ast.Load()),
            ),
        )
        return node


def instrument_power():
    fn = _PolynomialQuotient.power
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    visitor = PowerObserve()
    visitor.visit(tree)
    assert visitor.sites == ["result", "result", "value", "exponent"]
    namespace = dict(fn.__globals__)
    exec(
        compile(ast.fix_missing_locations(tree), "<source cached power>", "exec"),
        namespace,
    )
    return namespace[fn.__name__], namespace


def instrument_mul():
    fn = _PolynomialQuotient.mul
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    node = tree.body[0]
    assert len(node.body) == 1 and isinstance(node.body[0], ast.Return)
    ret = node.body[0]
    assert (
        isinstance(ret.value, ast.Call)
        and isinstance(ret.value.func, ast.Attribute)
        and ret.value.func.attr == "reduce"
    )
    ret.value.args[0] = ast.Call(
        ast.Name("_input", ast.Load()), [ret.value.args[0]], []
    )
    ret.value = ast.Call(ast.Name("_output", ast.Load()), [ret.value], [])
    node.body = [
        ast.Expr(
            ast.Call(
                ast.Name("_observe", ast.Load()),
                [ast.Constant("mul-left"), ast.Name("left", ast.Load())],
                [],
            )
        ),
        ast.Expr(
            ast.Call(
                ast.Name("_observe", ast.Load()),
                [ast.Constant("mul-right"), ast.Name("right", ast.Load())],
                [],
            )
        ),
        ret,
    ]
    namespace = dict(fn.__globals__)
    exec(
        compile(ast.fix_missing_locations(tree), "<source modular product>", "exec"),
        namespace,
    )
    return namespace[fn.__name__], namespace


PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!);
 BigInteger[] m=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
 NativeRing ring=new(p,m);List<object> replies=[];
 foreach(JsonElement request in row[2].EnumerateArray()){
  BigInteger e=BigInteger.Parse(request[0].GetString()!);
  BigInteger[] value=request[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
  BigInteger[] plain=[],observed=[];bool rejectedPlain=false,rejectedObserved=false;
  try{plain=ring.PlainPower(value,e);}catch(ArgumentOutOfRangeException){rejectedPlain=true;}
  Observe.Events=[];
  try{observed=ring.ObservedPower(value,e);}catch(ArgumentOutOfRangeException){rejectedObserved=true;}
  if(rejectedPlain!=rejectedObserved||!plain.SequenceEqual(observed)||!ring.PlainCache.SequenceEqual(ring.ObservedCache))throw new Exception("Power instrumentation changed results/cache");
  replies.Add(new{rejected=rejectedObserved,values=observed.Select(x=>x.ToString()).ToArray(),cache=ring.ObservedCache.Select(x=>x.ToString()).ToArray(),events=Observe.Events});
 }
 results.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""


def harness(work):
    project, config, _ = fast_harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    power = source_slice(
        source,
        "    private BigInteger[] PPower(",
        "    internal (TorsionPoint First, TorsionPoint Second) FrobeniusPoints(",
    )
    multiply = source_slice(
        source, "    private BigInteger[] PMul(", "    internal TorsionElement Zero"
    )
    observed = power.replace(
        "private BigInteger[] PPower(", "internal BigInteger[] ObservedPower(", 1
    ).replace("PMul(", "ObservedPMul(")
    replacements = {
        "        BigInteger[] result = [1];": '        BigInteger[] result = [1];\n        Observe.Put("pow-initial",result);',
        "        while (exponent > 0)\n        {": '        while (exponent > 0)\n        {\n            Observe.Put("pow-exponent",new BigInteger[]{exponent});',
        "            if (!exponent.IsEven) result = ObservedPMul(result, value);": '            if (!exponent.IsEven){result = ObservedPMul(result, value);Observe.Put("pow-acc",result);}',
        "            value = ObservedPMul(value, value);": '            value = ObservedPMul(value, value);\n            Observe.Put("pow-base",value);',
        "            exponent >>= 1;": '            exponent >>= 1;\n            Observe.Put("pow-shift",new BigInteger[]{exponent});',
    }
    for old, new in replacements.items():
        assert observed.count(old) == 1, old
        observed = observed.replace(old, new)
    observed_mul = multiply.replace("PMul(", "ObservedPMul(", 1)
    old = "=> Reduce(_polys.Mul(left, right));"
    new = '{Observe.Put("mul-left",left);Observe.Put("mul-right",right);BigInteger[] input=_polys.Mul(left,right);Observe.Put("mul-input",input);BigInteger[] result=ObservedReduce(input);Observe.Put("mul-value",result);return result;}'
    assert observed_mul.count(old) == 1
    observed_mul = observed_mul.replace(old, new)
    additions = (
        power
        + multiply
        + observed
        + observed_mul
        + "internal BigInteger[] PlainPower(BigInteger[] v,BigInteger e)=>PPower(v,e);\n"
    )
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    path.write_text(code.replace(marker, additions + marker), encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    return project, config, sha256((code + additions).encode()).hexdigest()


def cases():
    rng = random.Random(0xA6D1A)
    for p in (2, 17, 2**127 - 1):
        for d in (0, 1, 7, 95, 96, 97):
            for dense in (False, True):
                m = tuple(rng.randrange(p) if dense else 0 for _ in range(d)) + (1,)
                actions = []
                for e, n in (
                    (0, d + 3),
                    (1, d + 2),
                    (2, 0),
                    (3, d + 1),
                    (16, d),
                    (31, d + 1),
                    (257, 1),
                    (-1, 0),
                    (-(2**65), 2),
                ):
                    values = tuple(
                        rng.randrange(
                            -(2 ** (2 * p.bit_length())), 2 ** (2 * p.bit_length())
                        )
                        for _ in range(n)
                    )
                    if n > 1:
                        values = values[:-1] + (0,)
                    actions.append((e, values))
                if d == 1:
                    actions.append((2**31 + 1, (-3, 5)))
                yield p, m, actions


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    fn, power_ns = instrument_power()
    mul, mul_ns = instrument_mul()
    fast, fast_ns = instrument_fast()
    grow, grow_ns = instrument_cache()
    matrix, expected = [], []
    totals = dict(
        freshRings=0,
        powerCalls=0,
        acceptedPowers=0,
        negativeRejections=0,
        zeroExponents=0,
        rounds=0,
        multiplications=0,
        finalSquares=0,
        pythonProjectedCost=0,
        csharpProjectedCost=0,
    )
    max_height = max_width = max_exponent_bits = 0
    for p, m, actions in cases():
        totals["freshRings"] += 1
        matrix.append(
            [
                str(p),
                list(map(str, m)),
                [[str(e), list(map(str, v))] for e, v in actions],
            ]
        )
        plain, observed = _PolynomialQuotient(p, m), _PolynomialQuotient(p, m)
        observed.mul = types.MethodType(mul, observed)
        observed._reduce_fast = types.MethodType(fast, observed)
        observed._inverse_reversed_modulus = types.MethodType(grow, observed)
        py_cache = cs_cache = (1,)
        replies = []
        for e, value in actions:
            totals["powerCalls"] += 1
            trace = []

            def observe(k, v, trace=trace):
                trace.append(event(k, v))

            for ns in (power_ns, mul_ns, fast_ns, grow_ns):
                ns["_observe"] = observe

            def captured(kind, values, observe=observe):
                observe(kind, values)
                return values

            mul_ns["_input"] = lambda v: captured("mul-input", v)
            mul_ns["_output"] = lambda v: captured("mul-value", v)
            width = max(
                1,
                len(m) - 1,
                len(value),
                (len(py_cache) + 1) // 2,
                (len(cs_cache) + 1) // 2,
            )
            height = max(
                p.bit_length(), max((abs(v).bit_length() for v in value), default=0)
            )
            max_height = max(max_height, height)
            max_width = max(max_width, width)
            max_exponent_bits = max(max_exponent_bits, abs(e).bit_length())
            if e < 0:
                for execute in (
                    partial(fn, observed, value, e),
                    partial(plain.power, value, e),
                ):
                    try:
                        execute()
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("Negative exponent accepted")
                assert not trace
                assert plain._reverse_inverse == observed._reverse_inverse == py_cache
                replies.append(
                    dict(
                        rejected=True,
                        values=[],
                        cache=list(map(str, cs_cache)),
                        events=[],
                    )
                )
                totals["negativeRejections"] += 1
                continue
            py, py_cache, events, work, rounds, calls = power_model(
                p, m, value, e, py_cache, False, height, width
            )
            cs, cs_cache, cs_events, cs_work, cs_rounds, cs_calls = power_model(
                p, m, value, e, cs_cache, True, height, width
            )
            assert rounds == cs_rounds and calls == cs_calls
            actual = fn(observed, value, e)
            assert (
                actual == plain.power(value, e) == py == cs == reference(p, m, value, e)
            )
            assert (
                trace == events
                and observed._reverse_inverse == plain._reverse_inverse == py_cache
            )
            totals["acceptedPowers"] += 1
            totals["zeroExponents"] += not e
            totals["rounds"] += rounds
            totals["multiplications"] += calls
            totals["finalSquares"] += bool(e)
            totals["pythonProjectedCost"] += work
            totals["csharpProjectedCost"] += cs_work
            replies.append(
                dict(
                    rejected=False,
                    values=list(map(str, cs)),
                    cache=list(map(str, cs_cache)),
                    events=cs_events,
                )
            )
        expected.append(replies)
    workdir = ROOT / "outputs/research/mathematics/schoof-cached-power-host"
    workdir.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = harness(workdir)
    inputs, outputs = workdir / "input.json", workdir / "output.json"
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
        for i, (a, b) in enumerate(zip(actual, expected, strict=True)):
            for j, (x, y) in enumerate(zip(a, b, strict=True)):
                assert x == y, (i, j, x, y)
        raise AssertionError("Output shape mismatch")
    assert all(
        sha256((ROOT / n).read_bytes()).hexdigest() == h for n, h in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=pins,
        inputSha256=sha256(encoded.encode()).hexdigest(),
        nativeMethodsSourceSha256=native_hash,
        **{k: str(v) if k.endswith("Cost") else v for k, v in totals.items()},
        maximumOperandBits=max_height,
        maximumWidth=max_width,
        maximumExponentBits=max_exponent_bits,
        scope="Pure deterministic polynomial powers and signed modular products. Unchanged Python/C# source methods, exact source-instrumented copies and independent state/cost models agree on every exponent, result/base update, product input/output, generated reciprocal cache and final array. Every actual multiply and complete power cost obeys the uniform Lean budget. Exact rounds and calls include the final unused square; exponent validation, zero exponent, empty/signed/unreduced bases, high zeros, constant moduli, both sides of degree 96 and reused caches are covered. Independent manual schoolbook power/reduction checks every returned array. Constructor, Frobenius projection, division-polynomial memoization and whole-counter composition remain separate. No protocol, probability, compiler, allocation or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-cached-power-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print("PASS", totals)


if __name__ == "__main__":
    entrypoint(main)
