"""Literal Python/C# cached Newton states, precision and arithmetic costs."""

# Preserve exact native statements in the isolated source harness.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import random
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_euclid_work import budgets, norm_cost
from check_schoof_karatsuba_work import model as convolution_model
from check_schoof_quotient_work import charge, source_slice

sys.path.insert(0, str(ROOT))
from Python.Set8.schoof import _PolynomialQuotient  # noqa: E402

MODULES = (
    "SchoofNewtonPrecisionWork",
    "SchoofFixedCanonicalArrays",
    "SchoofNewtonCanonicalStep",
    "SchoofNewtonStepWork",
    "SchoofNewtonCacheExecution",
    "SchoofNewtonCacheLifecycle",
    "SchoofNewtonFastExecution",
)
SOURCES = (
    "scripts/check_schoof_newton_cache_work.py",
    "scripts/check_schoof_euclid_work.py",
    "scripts/check_schoof_karatsuba_work.py",
    "scripts/check_schoof_quotient_work.py",
    "Python/Set8/schoof.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
) + tuple(f"lean/{n}.lean" for n in MODULES)


def event(kind, values):
    return dict(kind=kind, values=list(map(str, values)))


def step_budget(bits, limit):
    width = 5 * limit.bit_length() + 2 * bits + 4
    correction = (width + 3) ** 2 + (width + bits + 3) ** 2 + 6
    retain = (width + bits + 1) ** 2 + 2
    return 2 * budgets(bits, limit)[0] + limit * (correction + retain + 3) + 6


def grow_model(p, a, cache, target, csharp):
    cache = tuple(cache)
    initial_length = len(cache)
    events = []
    widths = []
    work = 1
    limit = max(len(cache), target)
    while len(cache) < target:
        width = min(2 * len(cache), target)
        assert len(cache) < width <= 2 * len(cache) and width <= target
        widths.append(width)
        events.append(event("width", (width,)))
        raw, first_cost, _, _ = convolution_model(not csharp, a[:width], cache)
        product = tuple(x % p for x in raw)
        if csharp:
            while product and not product[-1]:
                product = product[:-1]
            first_cost += norm_cost(p, raw)
        else:
            product = raw
        events.append(event("product", product))
        correction = []
        correction_cost = 1
        for i in range(width):
            constant = 2 if i == 0 else 0
            value = product[i] if i < len(product) else 0
            difference = constant - value
            correction_cost += charge(constant, value) + charge(difference, p) + 6
            correction.append(difference % p)
        correction = tuple(correction)
        events.append(event("correction", correction))
        raw, second_cost, _, _ = convolution_model(not csharp, cache, correction)
        if csharp:
            second_cost += norm_cost(p, raw)
            retained = width + 1
        else:
            retained = norm_cost(p, raw[:width]) + width + 1
        step_cost = (
            first_cost
            + correction_cost
            + second_cost
            + retained
            + min(len(a), width)
            + width
            + 3
        )
        assert step_cost <= step_budget(p.bit_length(), width)
        assert len(raw) >= width
        cache = tuple(x % p for x in raw[:width])
        assert len(cache) == width and all(0 <= x < p for x in cache)
        events.append(event("inverse", cache))
        work += step_cost + 3
    assert len(cache) == limit
    assert (
        len(widths) <= target.bit_length()
        and len(widths) <= len(cache) - initial_length
    )
    assert work <= len(widths) * (step_budget(p.bit_length(), limit) + 3) + 1
    reciprocal, _, _, _ = convolution_model(True, a, cache[:target])
    assert all(
        (reciprocal[i] if i < len(reciprocal) else 0) % p == (1 if i == 0 else 0)
        for i in range(target)
    )
    return cache, cache[:target], events, work + len(a) + target + 3, len(widths)


class Observe(ast.NodeTransformer):
    def __init__(self):
        self.sites = []

    def visit_Assign(self, node):
        self.generic_visit(node)
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"width", "product", "correction"} or (
                name == "inverse" and isinstance(node.value, ast.Call)
            ):
                self.sites.append(name)
                values = (
                    ast.Tuple([ast.Name(name, ast.Load())], ast.Load())
                    if name == "width"
                    else ast.Name(name, ast.Load())
                )
                callback = ast.Expr(
                    ast.Call(
                        ast.Name("_observe", ast.Load()),
                        [ast.Constant(name), values],
                        [],
                    )
                )
                return [node, callback]
        return node


def instrument_python():
    fn = _PolynomialQuotient._inverse_reversed_modulus
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    transform = Observe()
    transform.visit(tree)
    assert transform.sites == ["width", "product", "correction", "inverse"]
    namespace = dict(fn.__globals__)
    exec(
        compile(ast.fix_missing_locations(tree), "<source cached Newton>", "exec"),
        namespace,
    )
    return namespace[fn.__name__], namespace


CS_PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!);
 BigInteger[] m=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
 NativeRing ring=new(p,m);List<object> replies=[];
 foreach(JsonElement request in row[2].EnumerateArray()){
  int width=request.GetInt32();var original=ring.Plain(width);Observe.Events=[];var observed=ring.Observed(width);
  if(!original.SequenceEqual(observed)||!ring.PlainCache.SequenceEqual(ring.ObservedCache))throw new Exception("Instrumentation changed cache");
  replies.Add(new{cache=ring.ObservedCache.Select(x=>x.ToString()).ToArray(),reply=observed.Select(x=>x.ToString()).ToArray(),events=Observe.Events});
 }
 results.Add(replies);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""
CS_OBSERVE = r"""
internal static class Observe{
 internal static List<object> Events=[];
 internal static void Put(string kind,IEnumerable<BigInteger> values)=>Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});
}
"""


def harness(work):
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    field = source_slice(
        source,
        "internal sealed class PolynomialField(BigInteger prime)",
        "    internal (BigInteger[] Quotient",
    )
    method = source_slice(
        source,
        "    private BigInteger[] InverseReversedModulus(",
        "    internal bool VerifyReverseInverse(",
    )
    observed = method.replace("InverseReversedModulus(", "ObservedInverse(", 1).replace(
        "_reverseInverse", "_observedCache"
    )
    replacements = {
        "            int width = Math.Min(2 * inverse.Length, length);": '            int width = Math.Min(2 * inverse.Length, length);\n            Observe.Put("width",new BigInteger[]{width});',
        "            BigInteger[] correction =": '            Observe.Put("product",product);\n            BigInteger[] correction =',
        "            BigInteger[] grown =": '            Observe.Put("correction",correction);\n            BigInteger[] grown =',
        "                index < grown.Length ? grown[index] : BigInteger.Zero).ToArray();": '                index < grown.Length ? grown[index] : BigInteger.Zero).ToArray();\n            Observe.Put("inverse",inverse);',
    }
    for original, replacement in replacements.items():
        assert observed.count(original) == 1
        observed = observed.replace(original, replacement)
    number_source = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    scalar_mod = source_slice(
        number_source,
        "    public static BigInteger Mod(",
        "    public static BigInteger Inverse(",
    )
    code = "using System.Numerics;\n" + field + "}\n"
    code += "internal sealed class NativeRing {private readonly PolynomialField _polys;private readonly BigInteger[] _modulus;private BigInteger[] _reverseInverse=[1],_observedCache=[1];\n"
    code += "internal NativeRing(BigInteger p,BigInteger[] m){_polys=new(p);_modulus=m;}\ninternal BigInteger[] Plain(int n)=>InverseReversedModulus(n);internal BigInteger[] Observed(int n)=>ObservedInverse(n);internal BigInteger[] PlainCache=>_reverseInverse;internal BigInteger[] ObservedCache=>_observedCache;\n"
    code += (
        method
        + observed
        + "}\ninternal static class NumberTheory{\n"
        + scalar_mod
        + "}\n"
        + CS_OBSERVE
    )
    (work / "Native.cs").write_text(code, encoding="utf8")
    (work / "Program.cs").write_text(CS_PROGRAM, encoding="utf8")
    project = work / "NewtonCacheWork.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    return project, config, sha256((field + method + scalar_mod).encode()).hexdigest()


def cases():
    rng = random.Random(0xA6C3)
    for p in (2, 3, 17, 257, 2**127 - 1):
        for degree in (0, 1, 2, 7, 31, 95, 96, 97, 128):
            for dense in (False, True):
                m = tuple(rng.randrange(p) if dense else 0 for _ in range(degree)) + (
                    1,
                )
                targets = [
                    0,
                    1,
                    2,
                    3,
                    5,
                    4,
                    10,
                    9,
                    17,
                    16,
                    33,
                    32,
                    65,
                    64,
                    129,
                    128,
                    257,
                    1,
                    0,
                    257,
                ]
                if degree in (0, 96):
                    targets = list(range(34)) + targets
                yield p, m, targets


def command(*args):
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    fn, namespace = instrument_python()
    matrix, expected = [], []
    requests = updates = hits = 0
    python_cost = csharp_cost = 0
    for p, m, targets in cases():
        matrix.append([str(p), list(map(str, m)), targets])
        plain, observed = _PolynomialQuotient(p, m), _PolynomialQuotient(p, m)
        cache = (1,)
        cs_cache = (1,)
        cs_replies = []
        total_updates = 0
        session_python_cost = session_csharp_cost = 0
        for target in targets:
            before = len(cache)
            cache, reply, events, work, count = grow_model(
                p, m[::-1], cache, target, False
            )
            cs_cache, cs_reply, cs_events, cs_work, cs_count = grow_model(
                p, m[::-1], cs_cache, target, True
            )
            assert cache == cs_cache and reply == cs_reply and count == cs_count
            trace = []
            namespace["_observe"] = lambda kind, values, trace=trace: trace.append(
                event(kind, values)
            )
            actual = fn(observed, target)
            assert actual == plain._inverse_reversed_modulus(target) == reply
            assert observed._reverse_inverse == plain._reverse_inverse == cache
            assert trace == events
            assert count <= len(cache) - before
            if target <= before:
                hits += 1
                assert work == len(m) + target + 4 and cache == cs_cache
            total_updates += count
            requests += 1
            updates += count
            python_cost += work
            csharp_cost += cs_work
            session_python_cost += work
            session_csharp_cost += cs_work
            cs_replies.append(
                dict(
                    cache=list(map(str, cs_cache)),
                    reply=list(map(str, cs_reply)),
                    events=cs_events,
                )
            )
        assert len(cache) == max(1, *targets) and total_updates <= len(cache) - 1
        limit = max(1, *targets)
        budget = (limit - 1) * (step_budget(p.bit_length(), limit) + 3) + len(
            targets
        ) * (len(m) + limit + 4)
        assert session_python_cost <= budget and session_csharp_cost <= budget
        expected.append(cs_replies)
    work = ROOT / "outputs/research/mathematics/schoof-newton-cache-host"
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
    assert json.loads(outputs.read_text()) == expected
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=pins,
        inputSha256=sha256(encoded.encode()).hexdigest(),
        nativeMethodsSourceSha256=native_hash,
        freshCaches=len(matrix),
        requests=requests,
        newtonUpdates=updates,
        cacheHits=hits,
        maximumRequestedWidth=257,
        pythonProjectedCost=str(python_cost),
        csharpProjectedCost=str(csharp_cost),
        scope="Pure deterministic reciprocal-cache arithmetic. Unchanged Python/C# source methods and source-instrumented copies agree with independent fixed-array models on every grown width, first product, correction vector, retained inverse, reply and persistent cache. Both raw Python and normalized/trimmed/padded C# products are checked, including zero high cells, characteristic two, requests of zero, shorter requests, repeated hits and tiny consecutive increases. Every reply satisfies its reciprocal polynomial congruence. Exact primitive cost projections obey the proved per-step/per-request and amortized session budgets. Each case starts with a fresh seed. The complete fast-reducer/verification/threshold-dispatch cost composition remains separate; this receipt makes no whole-counter, protocol, distribution, compiler, allocator or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-newton-cache-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(matrix)} fresh caches; {requests} requests; {updates} Newton updates; {hits} cache hits"
    )


if __name__ == "__main__":
    entrypoint(main)
