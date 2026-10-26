"""Native fast-remainder/verification/dispatch traces and complete work."""

# Preserve exact extracted source statements in the isolated harness.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import random
import textwrap
import types
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_euclid_work import budgets, norm_cost
from check_schoof_karatsuba_work import model as convolution_model
from check_schoof_newton_cache_work import (
    command,
    event,
    grow_model,
    step_budget,
)
from check_schoof_newton_cache_work import (
    harness as cache_harness,
)
from check_schoof_newton_cache_work import (
    instrument_python as instrument_cache,
)
from check_schoof_quotient_work import charge, source_slice

from Python.Set8.schoof import _PolynomialQuotient

MODULES = (
    "SchoofFastCellWork",
    "SchoofFastReducerWork",
    "SchoofReverseInverseVerification",
    "SchoofReductionDispatchWork",
)
SOURCES = (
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
) + tuple(f"lean/{name}.lean" for name in MODULES)


def normalize(p, values):
    result = tuple(x % p for x in values)
    while result and result[-1] == 0:
        result = result[:-1]
    return result


def product_model(p, left, right, csharp):
    raw, cost, _, _ = convolution_model(not csharp, left, right)
    return (
        (normalize(p, raw), cost + norm_cost(p, raw), raw)
        if csharp
        else (raw, cost, raw)
    )


def units(bits, limit):
    B = 5 * limit.bit_length() + 2 * bits + 4
    retain = (B + bits + 1) ** 2 + 2
    cell = (2 * B + 1) ** 2 + (B + bits + 2) ** 2 + (bits + 1) ** 2 + 6
    finish = (B + bits + 2) ** 2 + 3
    return B, retain, cell, finish


def fast_budget(bits, input_bits, count, limit):
    _, retain, cell, finish = units(bits, limit)
    prep = count * ((input_bits + bits + 1) ** 2 + 4) + 4
    short = limit * ((2 * bits + 1) ** 2 + 4) + 5
    long = (
        limit.bit_length() * (step_budget(bits, limit) + 3)
        + 2 * budgets(bits, limit)[0]
        + limit * (retain + cell + finish + 9)
        + 18
    )
    return prep + max(short, long)


def cell_cost(p, left, right, modulo, compared):
    return (
        charge(left, right)
        + (charge(left - right, p) if modulo else 0)
        + (charge((left - right) % p, 0) if compared else 0)
        + 6
    )


def fast_model(p, m, source, cache, csharp):
    n, degree = len(source), len(m) - 1
    values = tuple(x % p for x in source)
    trim = n - len(normalize(p, source)) + 1
    prep = norm_cost(p, source) + (trim if csharp else 0) + n + 2
    if csharp:
        values = normalize(p, values)
    events = [event("fast-values", values)]
    if len(values) <= degree:
        out = normalize(p, values)
        checks = len(values) - len(out) + 1
        short = (0 if csharp else norm_cost(p, values) + checks) + len(values) + 3
        return out, cache, events, prep + short
    width = len(values) - degree
    high = values[-width:][::-1]
    events += [event("fast-width", (width,)), event("fast-high", high)]
    cache, inverse, cache_events, request_cost, _ = grow_model(
        p, m[::-1], cache, width, csharp
    )
    events += cache_events + [event("fast-inverse", inverse)]
    reverse_product, first_work, raw = product_model(p, high, inverse, csharp)
    if csharp:
        events.append(event("fast-reverse-product", reverse_product))
        retain_work = width + 1
        reversed_quotient = tuple(
            reverse_product[i] if i < len(reverse_product) else 0 for i in range(width)
        )
    else:
        retain_work = norm_cost(p, raw[:width]) + width + 1
        reversed_quotient = tuple(x % p for x in raw[:width])
    quotient = reversed_quotient[::-1]
    multiplied, second_work, _ = product_model(p, quotient, m, csharp)
    events += [
        event("fast-quotient-reverse", reversed_quotient),
        event("fast-quotient", quotient),
        event("fast-product", multiplied),
    ]
    assert len(quotient) == width
    if not csharp:
        assert len(multiplied) == len(values)

    def difference(i):
        return values[i] - (multiplied[i] if i < len(multiplied) else 0)

    high_work = 1
    for i in range(degree, len(values)):
        high_work += cell_cost(
            p, values[i], multiplied[i] if i < len(multiplied) else 0, True, True
        )
        assert difference(i) % p == 0
    low_work = 1 + sum(
        cell_cost(
            p, values[i], multiplied[i] if i < len(multiplied) else 0, not csharp, False
        )
        for i in range(degree)
    )
    low = tuple(difference(i) if csharp else difference(i) % p for i in range(degree))
    out = normalize(p, low)
    finish_work = norm_cost(p, low) + degree - len(out) + 1
    work = (
        prep
        + request_cost
        + first_work
        + retain_work
        + second_work
        + high_work
        + low_work
        + finish_work
        + 3 * len(values)
        + degree
        + 2 * width
        + 8
    )
    return out, cache, events, work


def verify_model(p, m, target, cache):
    if not target:
        return False, cache, [], 1
    a = m[::-1]
    cache, inverse, events, request, _ = grow_model(p, a, cache, target, True)
    product, multiply, _ = product_model(p, a, inverse, True)
    events += [event("verify-inverse", inverse), event("verify-product", product)]
    checks = 1
    for i in range(target):
        value = product[i] if i < len(product) else 0
        constant = 1 if i == 0 else 0
        assert value % p == constant
        checks += charge(value, p) + charge(value % p, constant) + 6
    return True, cache, events, request + multiply + checks + len(a) + 8


class FastObserve(ast.NodeTransformer):
    names = {
        "values": "values",
        "quotient_length": "width",
        "reverse_high": "high",
        "inverse": "inverse",
        "quotient_reverse": "quotient-reverse",
        "quotient": "quotient",
        "product": "product",
    }

    def __init__(self):
        self.sites = []

    def visit_Assign(self, node):
        self.generic_visit(node)
        if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            return node
        name = node.targets[0].id
        if name not in self.names:
            return node
        self.sites.append(name)
        values = ast.Name(name, ast.Load())
        if name == "quotient_length":
            values = ast.Tuple([values], ast.Load())
        callback = ast.Expr(
            ast.Call(
                ast.Name("_observe", ast.Load()),
                [ast.Constant("fast-" + self.names[name]), values],
                [],
            )
        )
        return [node, callback]


def instrument_fast():
    fn = _PolynomialQuotient._reduce_fast
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    visitor = FastObserve()
    visitor.visit(tree)
    assert visitor.sites == list(FastObserve.names)
    namespace = dict(fn.__globals__)
    exec(
        compile(ast.fix_missing_locations(tree), "<source fast remainder>", "exec"),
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
  string kind=request[0].GetString()!; Observe.Events=[];
  if(kind=="verify"){
   int width=request[1].GetInt32();bool plain=false,observed=false;
   try{plain=ring.VerifyReverseInverse(width);}catch(ArgumentOutOfRangeException){if(width>0)throw;}
   Observe.Events=[];
   try{observed=ring.ObservedVerify(width);}catch(ArgumentOutOfRangeException){if(width>0)throw;}
   if(plain!=observed)throw new Exception("Verifier instrumentation differs");
   replies.Add(new{accepted=observed,cache=ring.ObservedCache.Select(x=>x.ToString()).ToArray(),events=Observe.Events});
  }else{
   BigInteger[] values=request[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
   var plain=kind=="fast"?ring.PlainFast(values):ring.Reduce(values);Observe.Events=[];
   var observed=kind=="fast"?ring.ObservedFast(values):ring.ObservedReduce(values);
   if(!plain.SequenceEqual(observed))throw new Exception("Reducer instrumentation differs");
   replies.Add(new{values=observed.Select(x=>x.ToString()).ToArray(),cache=ring.ObservedCache.Select(x=>x.ToString()).ToArray(),events=Observe.Events});
  }
  if(!ring.PlainCache.SequenceEqual(ring.ObservedCache))throw new Exception("Persistent caches differ");
 }
 results.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""


def harness(work):
    project, config, _ = cache_harness(work)
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    school = source_slice(
        source,
        "    internal BigInteger[] ReduceSchoolbook(",
        "    private BigInteger[] InverseReversedModulus(",
    )
    verify = source_slice(
        source,
        "    internal bool VerifyReverseInverse(",
        "    private BigInteger[] ReduceFast(",
    )
    fast = source_slice(
        source,
        "    private BigInteger[] ReduceFast(",
        "    internal BigInteger[] Reduce(",
    )
    dispatch = source_slice(
        source, "    internal BigInteger[] Reduce(", "    private BigInteger[] PAdd("
    )
    observed = fast.replace(
        "private BigInteger[] ReduceFast(", "internal BigInteger[] ObservedFast(", 1
    ).replace("InverseReversedModulus(", "ObservedInverse(")
    replacements = {
        "        BigInteger[] values = _polys.Normalize(source);": '        BigInteger[] values = _polys.Normalize(source);\n        Observe.Put("fast-values",values);',
        "        int quotientLength = values.Length - degree;": '        int quotientLength = values.Length - degree;\n        Observe.Put("fast-width",new BigInteger[]{quotientLength});',
        "        BigInteger[] reversedHigh = [.. values.TakeLast(quotientLength).Reverse()];": '        BigInteger[] reversedHigh = [.. values.TakeLast(quotientLength).Reverse()];\n        Observe.Put("fast-high",reversedHigh);',
        "        BigInteger[] inverse = ObservedInverse(quotientLength);": '        BigInteger[] inverse = ObservedInverse(quotientLength);\n        Observe.Put("fast-inverse",inverse);',
        "        BigInteger[] reversedProduct = _polys.Mul(reversedHigh, inverse);": '        BigInteger[] reversedProduct = _polys.Mul(reversedHigh, inverse);\n        Observe.Put("fast-reverse-product",reversedProduct);',
        "            .ToArray();": '            .ToArray();\n        Observe.Put("fast-quotient-reverse",reversedQuotient);',
        "        BigInteger[] quotient = [.. reversedQuotient.Reverse()];": '        BigInteger[] quotient = [.. reversedQuotient.Reverse()];\n        Observe.Put("fast-quotient",quotient);',
        "        BigInteger[] product = _polys.Mul(quotient, _modulus);": '        BigInteger[] product = _polys.Mul(quotient, _modulus);\n        Observe.Put("fast-product",product);',
    }
    for original, replacement in replacements.items():
        assert observed.count(original) == 1, original
        observed = observed.replace(original, replacement)
    observed_verify = (
        verify.replace("VerifyReverseInverse(", "ObservedVerify(", 1)
        .replace("InverseReversedModulus(", "ObservedInverse(")
        .replace("_reverseInverse", "_observedCache")
    )
    for original, replacement in {
        "        BigInteger[] inverse = ObservedInverse(length);": '        BigInteger[] inverse = ObservedInverse(length);\n        Observe.Put("verify-inverse",inverse);',
        "        BigInteger[] product = _polys.Mul([.. _modulus.Reverse()], inverse);": '        BigInteger[] product = _polys.Mul([.. _modulus.Reverse()], inverse);\n        Observe.Put("verify-product",product);',
    }.items():
        assert observed_verify.count(original) == 1
        observed_verify = observed_verify.replace(original, replacement)
    additions = school + verify + fast + dispatch + observed + observed_verify
    additions += "private const int FastReductionDegree=96;internal BigInteger[] PlainFast(BigInteger[] v)=>ReduceFast(v);internal BigInteger[] ObservedReduce(BigInteger[] v)=>_modulus.Length-1>=96?ObservedFast(v):ReduceSchoolbook(v);\n"
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    path.write_text(code.replace(marker, additions + marker), encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    return project, config, sha256((code + additions).encode()).hexdigest()


def cases():
    rng = random.Random(0xA6C3B)
    for p in (2, 17, 2**127 - 1):
        for degree in (0, 1, 7, 95, 96, 97, 128):
            for dense in (False, True):
                m = tuple(rng.randrange(p) if dense else 0 for _ in range(degree)) + (
                    1,
                )
                actions = []
                for n in (
                    0,
                    1,
                    degree,
                    degree + 1,
                    degree + 3,
                    degree + 65,
                    degree + 2,
                    degree + 129,
                    degree + 1,
                ):
                    values = tuple(
                        rng.randrange(
                            -(2 ** (2 * p.bit_length())), 2 ** (2 * p.bit_length())
                        )
                        for _ in range(n)
                    )
                    if n > 1:
                        values = values[:-1] + (0,)
                    actions += [("fast", values), ("reduce", values)]
                actions += [("verify", n) for n in (0, 1, 3, 2, 65, 1, 129, 0)]
                actions += [("fast", tuple(range(degree + 5)))]
                yield p, m, actions


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    fn, namespace = instrument_fast()
    cache_fn, cache_namespace = instrument_cache()
    matrix, expected = [], []
    totals = dict(
        freshRings=0,
        fastCalls=0,
        dispatchCalls=0,
        verifierCalls=0,
        zeroVerifierRejections=0,
        shortFastCalls=0,
        pythonProjectedCost=0,
        csharpProjectedCost=0,
    )
    for p, m, actions in cases():
        totals["freshRings"] += 1
        matrix.append(
            [
                str(p),
                list(map(str, m)),
                [
                    [kind, values if kind == "verify" else list(map(str, values))]
                    for kind, values in actions
                ],
            ]
        )
        plain, observed = _PolynomialQuotient(p, m), _PolynomialQuotient(p, m)
        observed._inverse_reversed_modulus = types.MethodType(cache_fn, observed)
        observed._reduce_fast = types.MethodType(fn, observed)
        py_cache = cs_cache = (1,)
        replies = []
        for kind, values in actions:
            if kind == "verify":
                target = values
                accepted, cs_cache, events, work = verify_model(p, m, target, cs_cache)
                limit = max(len(m), len(cs_cache), target)
                bits = p.bit_length()
                bound = (
                    limit.bit_length() * (step_budget(bits, limit) + 3)
                    + budgets(bits, limit)[0]
                    + limit * ((2 * bits + 1) ** 2 + (bits + 2) ** 2 + 9)
                    + 13
                )
                assert work <= bound
                totals["verifierCalls"] += 1
                totals["zeroVerifierRejections"] += not target
                totals["csharpProjectedCost"] += work
                replies.append(
                    dict(
                        accepted=accepted, cache=list(map(str, cs_cache)), events=events
                    )
                )
                continue
            trace = []
            namespace["_observe"] = cache_namespace["_observe"] = (
                lambda k, v, trace=trace: trace.append(event(k, v))
            )
            if kind == "fast" or len(m) - 1 >= 96:
                py_out, py_cache, py_events, py_work = fast_model(
                    p, m, values, py_cache, False
                )
                cs_out, cs_cache, cs_events, cs_work = fast_model(
                    p, m, values, cs_cache, True
                )
                actual = (
                    fn(observed, values) if kind == "fast" else observed.reduce(values)
                )
                original = (
                    plain._reduce_fast(values)
                    if kind == "fast"
                    else plain.reduce(values)
                )
                assert actual == original == py_out == cs_out
                assert observed._reverse_inverse == plain._reverse_inverse == py_cache
                assert trace == py_events
                limit = max(len(m), len(values), len(py_cache), len(cs_cache))
                input_bits = max((abs(v).bit_length() for v in values), default=0)
                bound = fast_budget(p.bit_length(), input_bits, len(values), limit)
                assert py_work <= bound and cs_work <= bound
                if kind == "reduce":
                    py_work += 1
                    cs_work += 1
                totals["shortFastCalls"] += len(values) <= len(m) - 1
            else:
                actual, original = observed.reduce(values), plain.reduce(values)
                assert actual == original
                assert py_cache == observed._reverse_inverse == plain._reverse_inverse
                cs_out, cs_events, cs_work = actual, [], 0
                py_work = 0
            totals["fastCalls" if kind == "fast" else "dispatchCalls"] += 1
            totals["pythonProjectedCost"] += py_work
            totals["csharpProjectedCost"] += cs_work
            replies.append(
                dict(
                    values=list(map(str, cs_out)),
                    cache=list(map(str, cs_cache)),
                    events=cs_events,
                )
            )
        expected.append(replies)
    work = ROOT / "outputs/research/mathematics/schoof-fast-reducer-host"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = harness(work)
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
        for i, (a, b) in enumerate(zip(actual, expected, strict=True)):
            for j, (x, y) in enumerate(zip(a, b, strict=True)):
                assert x == y, (i, j, x, y)
        raise AssertionError("Native output shape mismatch")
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
        scope="Pure deterministic polynomial arithmetic. Original native methods, source-instrumented copies and independent array models agree on canonical input, every fast quotient/product stage, generated Newton state, persistent cache and returned remainder. Positive-width C# verification and zero-width rejection are checked. Both sides of the exact degree-96 dispatch are exercised. Complete fast-call and verifier work projections obey the universal Lean budgets. Schoolbook dispatch here checks results/cache only; its complete work is certified by the separate quotient checker. Constructor work, whole-counter costs, compiler/allocation/wall-time and probability claims are excluded.",
    )
    (ROOT / "docs/benchmarks/schoof-fast-reducer-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print("PASS", totals)


if __name__ == "__main__":
    entrypoint(main)
