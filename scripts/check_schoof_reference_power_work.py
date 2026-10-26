"""Source standalone powers: nonmonic moduli, manual inverses and full work."""

# Exact C# method slices are intentionally retained in the offline harness.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import random
import textwrap
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_cached_power_work import PowerObserve, bit_budget, bit_cost, reference
from check_schoof_euclid_work import (
    budgets,
    inverse_budget,
    inverse_cost,
    norm_cost,
    trim_checks,
)
from check_schoof_fast_reducer_work import normalize
from check_schoof_karatsuba_work import model as convolution_model
from check_schoof_newton_cache_work import CS_OBSERVE, command, event
from check_schoof_quotient_work import charge, source_slice
from check_schoof_quotient_work import model as division_model

from Python.Set8.division_polynomials import (
    divide,
    divide_reference,
    multiply,
    power_mod,
)
from Python.Set8.number_theory import inverse
from Python.Set8.schoof import _PolynomialQuotient

MODULES = ("SchoofReferenceProductWork", "SchoofReferencePowerWork")
SOURCES = (
    "scripts/check_schoof_reference_power_work.py",
    "scripts/check_schoof_cached_power_work.py",
    "scripts/check_schoof_euclid_work.py",
    "scripts/check_schoof_fast_reducer_work.py",
    "scripts/check_schoof_karatsuba_work.py",
    "scripts/check_schoof_quotient_work.py",
    "scripts/check_schoof_newton_cache_work.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/schoof.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
    "tests/test_polynomial_power_domains.py",
) + tuple(f"lean/{m}.lean" for m in MODULES)


def div_budget(height, count, degree):
    update = (2 * height + 1) ** 2 + 2 * (3 * height + 1) ** 2 + 7
    factor = (2 * height + 1) ** 2 + (3 * height + 1) ** 2 + 4
    return (
        max(0, count - degree) * (factor + (degree + 1) * update + 8)
        + count * (2 * ((2 * height + 1) ** 2 + 2) + 4)
        + inverse_budget(height)
        + 9
    )


def unit_budget(height, degree, width):
    return budgets(height, width)[0] + div_budget(height, 2 * width, degree) + 2


def multiply_model(p, m, left, right, csharp, height, width):
    raw, work, _, _ = convolution_model(not csharp, left, right)
    product = normalize(p, raw)
    work += norm_cost(p, raw)
    output, stats = division_model(p, m, product, True)
    q, r = (tuple(map(int, values)) for values in output)
    assert divide(product, m, p) == divide_reference(product, m, p) == (q, r)
    allocated = max(0, len(product) - len(m) + 1)
    raw_q = q + (0,) * (allocated - len(q))
    work += (
        norm_cost(p, product)
        + trim_checks(product)
        + allocated
        + stats.cost
        + norm_cost(p, raw_q)
        + trim_checks(raw_q)
        + inverse_cost(m[-1], p)
        + 4
        + 2
    )
    inv = inverse(m[-1], p)
    events = [
        event("ref-left", left),
        event("ref-right", right),
        event("ref-product", product),
        event("div-input", product),
        event("div-modulus", m),
        event("div-inverse", (m[-1], p, inv)),
        event("div-quotient", q),
        event("div-remainder", r),
    ]
    assert len(r) <= len(m) - 1 and all(0 <= x < p for x in r)
    assert work <= unit_budget(height, len(m) - 1, width)
    return r, events, work


def model(p, m, value, exponent, csharp):
    if exponent < 0:
        return (), [], 0, 0, 0
    height = max(p.bit_length(), max((abs(v).bit_length() for v in value), default=0))
    width = max(1, len(m) - 1, len(value))
    original = exponent
    result = (1,)
    events = [event("pow-initial", result)]
    work = 1
    calls = rounds = 0
    while exponent:
        rounds += 1
        work += bit_cost(exponent)
        events.append(event("pow-exponent", (exponent,)))
        if exponent & 1:
            result, more, cost = multiply_model(
                p, m, result, value, csharp, height, width
            )
            events += more + [event("pow-acc", result)]
            work += cost
            calls += 1
        value, more, cost = multiply_model(p, m, value, value, csharp, height, width)
        events += more + [event("pow-base", value)]
        work += cost
        calls += 1
        exponent >>= 1
        events.append(event("pow-shift", (exponent,)))
    work += charge(original, 0) + 2
    bound = (
        original.bit_length()
        * (
            2 * unit_budget(height, len(m) - 1, width)
            + bit_budget(original.bit_length())
        )
        + (original.bit_length() + 1) ** 2
        + 3
    )
    assert (
        work <= bound
        and rounds == original.bit_length()
        and calls == rounds + original.bit_count()
    )
    return result, events, work, rounds, calls


class ObservePower(PowerObserve):
    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        assert isinstance(node.target, ast.Name) and node.target.id == "result"
        self.sites.append("result")
        return [node, self.callback("pow-initial", ast.Name("result", ast.Load()))]

    def visit_Assign(self, node):
        self.generic_visit(node)
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in {"result", "base"}
        ):
            name = node.targets[0].id
            self.sites.append(name)
            return [
                node,
                self.callback(
                    "pow-acc" if name == "result" else "pow-base",
                    ast.Name(name, ast.Load()),
                ),
            ]
        return node


def instrument():
    tree = ast.parse(textwrap.dedent(inspect.getsource(power_mod)))
    visitor = ObservePower()
    visitor.visit(tree)
    assert visitor.sites == ["result", "result", "base", "exponent"]
    namespace = dict(power_mod.__globals__)
    exec(
        compile(ast.fix_missing_locations(tree), "<source standalone power>", "exec"),
        namespace,
    )
    div_ns = dict(divide.__globals__)
    exec(
        compile(
            ast.parse(textwrap.dedent(inspect.getsource(divide))),
            "<source standalone division>",
            "exec",
        ),
        div_ns,
    )
    return namespace["power_mod"], namespace, div_ns["divide"], div_ns


PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!);
 BigInteger[] m=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
 PolynomialField ring=new(p);List<object> replies=[];
 foreach(JsonElement request in row[2].EnumerateArray()){
  BigInteger e=BigInteger.Parse(request[0].GetString()!);
  BigInteger[] value=request[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
  BigInteger[] plain=[],observed=[];bool rejectedPlain=false,rejectedObserved=false;
  try{plain=ring.PowerMod(value,e,m);}catch(ArgumentOutOfRangeException){rejectedPlain=true;}
  Observe.Events=[];
  try{observed=ring.ObservedPower(value,e,m);}catch(ArgumentOutOfRangeException){rejectedObserved=true;}
  if(rejectedPlain!=rejectedObserved||!plain.SequenceEqual(observed))throw new Exception("Changed reference-power result");
  replies.Add(new{rejected=rejectedObserved,values=observed.Select(x=>x.ToString()).ToArray(),events=Observe.Events});
 }
 results.Add(replies);
}
DomainPair domain=new();
foreach(BigInteger e in new BigInteger[]{-1,-BigInteger.Pow(2,512)}){
 bool rejected=false;try{domain.Power(new([3],[4]),e);}catch(ArgumentOutOfRangeException){rejected=true;}
 if(!rejected)throw new Exception("Negative pair exponent accepted");
}
var identity=domain.Power(new([3],[4]),0);
if(!identity.Constant.SequenceEqual(new BigInteger[]{1})||identity.TimesY.Length!=0)throw new Exception("Zero pair power changed");
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""
CS_HELPERS = r"""
    private BigInteger[] ObservedMul(BigInteger[] left,BigInteger[] right){
      Observe.Put("ref-left",left);Observe.Put("ref-right",right);
      BigInteger[] output=Mul(left,right);Observe.Put("ref-product",output);return output;
    }
    private BigInteger ObservedInverse(BigInteger value,BigInteger p){
      BigInteger output=NumberTheory.Inverse(value,p);Observe.Put("div-inverse",new[]{value,p,output});return output;
    }
    private (BigInteger[] Quotient,BigInteger[] Remainder) ObservedDiv(BigInteger[] left,BigInteger[] right){
      Observe.Put("div-input",left);Observe.Put("div-modulus",right);var answer=ObservedDivBody(left,right);
      Observe.Put("div-quotient",answer.Quotient);Observe.Put("div-remainder",answer.Remainder);return answer;
    }
"""


def harness(work):
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    field = source_slice(
        source,
        "internal sealed class PolynomialField(BigInteger prime)",
        "/// <summary>Odd division polynomials;",
    )
    power = source_slice(
        source,
        "    internal BigInteger[] PowerMod(",
        "}\n\n/// <summary>Odd division polynomials;",
    )
    observed = power.replace(" PowerMod(", " ObservedPower(", 1).replace(
        "Div(Mul(", "ObservedDiv(ObservedMul("
    )
    replacements = {
        "        BigInteger[] result = [1];": '        BigInteger[] result = [1];\n        Observe.Put("pow-initial",result);',
        "        while (exponent > 0)\n        {": '        while (exponent > 0)\n        {\n            Observe.Put("pow-exponent",new BigInteger[]{exponent});',
        "            if (!exponent.IsEven) result = ObservedDiv(ObservedMul(result, value), modulus).Remainder;": '            if (!exponent.IsEven){result = ObservedDiv(ObservedMul(result, value), modulus).Remainder;Observe.Put("pow-acc",result);}',
        "            value = ObservedDiv(ObservedMul(value, value), modulus).Remainder;": '            value = ObservedDiv(ObservedMul(value, value), modulus).Remainder;\n            Observe.Put("pow-base",value);',
        "            exponent >>= 1;": '            exponent >>= 1;\n            Observe.Put("pow-shift",new BigInteger[]{exponent});',
    }
    for old, new in replacements.items():
        assert observed.count(old) == 1, old
        observed = observed.replace(old, new)
    division = source_slice(
        source, "    internal (BigInteger[] Quotient", "    internal BigInteger[] Gcd("
    )
    division = division.replace(" Div(", " ObservedDivBody(", 1).replace(
        "NumberTheory.Inverse(right[^1], Prime)", "ObservedInverse(right[^1], Prime)"
    )
    end = field.rfind("}")
    field = field[:end] + observed + division + CS_HELPERS + field[end:]
    numbers = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    scalar = source_slice(
        numbers,
        "    public static BigInteger Mod(",
        "    public static BigInteger GcdManual(",
    )
    pair = source_slice(
        source, "    internal TorsionElement Power(", "    private BigInteger[] PPower("
    )
    record = next(
        line
        for line in source.splitlines()
        if line.startswith("internal readonly record struct TorsionElement(")
    )
    # This isolated domain check deliberately traps all pair arithmetic.
    domain = (
        'internal sealed class DomainPair{internal TorsionElement One=>new([1],[]);private TorsionElement Mul(TorsionElement x,TorsionElement y)=>throw new Exception("Pair domain check entered arithmetic");\n'
        + pair
        + "}\n"
    )
    code = (
        "using System.Numerics;\n"
        + field
        + "\ninternal static class NumberTheory{\n"
        + scalar
        + "}\n"
        + CS_OBSERVE
        + record
        + "\n"
        + domain
    )
    (work / "Native.cs").write_text(code, encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    project = work / "ReferencePowerWork.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    return project, config, sha256((field + scalar + pair).encode()).hexdigest()


def cases():
    rng = random.Random(0xA6D1B1)
    for p in (2, 17, 2**127 - 1):
        for degree in (0, 1, 7, 95, 96, 97):
            for dense in (False, True):
                for lead in sorted({1, p - 1}):
                    m = tuple(
                        rng.randrange(p) if dense else 0 for _ in range(degree)
                    ) + (lead,)
                    actions = []
                    for e, n in (
                        (0, degree + 3),
                        (1, degree + 2),
                        (2, 0),
                        (3, degree + 1),
                        (16, degree),
                        (31, degree + 1),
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
                    if degree == 1:
                        actions.append((2**31 + 1, (-3, 5)))
                    yield p, m, actions


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    fn, namespace, div_fn, div_namespace = instrument()
    matrix, expected = [], []
    totals = dict(
        freshModuli=0,
        nonmonicModuli=0,
        powerCalls=0,
        acceptedPowers=0,
        negativeRejections=0,
        zeroExponents=0,
        rounds=0,
        multiplications=0,
        manualScalarInversesPerHost=0,
        finalSquares=0,
        pythonProjectedCost=0,
        csharpProjectedCost=0,
    )
    for p, m, actions in cases():
        totals["freshModuli"] += 1
        totals["nonmonicModuli"] += m[-1] != 1
        matrix.append(
            [
                str(p),
                list(map(str, m)),
                [[str(e), list(map(str, v))] for e, v in actions],
            ]
        )
        replies = []
        for e, value in actions:
            totals["powerCalls"] += 1
            trace = []

            def observe(k, v, trace=trace):
                trace.append(event(k, v))

            def observed_inverse(v, p, observe=observe):
                answer = inverse(v, p)
                observe("div-inverse", (v, p, answer))
                return answer

            def observed_mul(left, right, p, observe=observe):
                observe("ref-left", left)
                observe("ref-right", right)
                answer = multiply(left, right, p)
                observe("ref-product", answer)
                return answer

            def observed_div(left, right, p, observe=observe):
                observe("div-input", left)
                observe("div-modulus", right)
                answer = div_fn(left, right, p)
                observe("div-quotient", answer[0])
                observe("div-remainder", answer[1])
                return answer

            namespace.update(
                _observe=observe, multiply=observed_mul, divide=observed_div
            )
            div_namespace["inverse"] = observed_inverse
            if e < 0:
                for execute, args in (
                    (fn, (value, e, m, p)),
                    (power_mod, (value, e, m, p)),
                ):
                    try:
                        execute(*args)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("Negative reference exponent accepted")
                assert not trace
                totals["negativeRejections"] += 1
                replies.append(dict(rejected=True, values=[], events=[]))
                continue
            py, events, work, rounds, calls = model(p, m, value, e, False)
            cs, cs_events, cs_work, cs_rounds, cs_calls = model(p, m, value, e, True)
            monic = tuple(v * inverse(m[-1], p) % p for v in m)
            assert (
                fn(value, e, m, p)
                == power_mod(value, e, m, p)
                == py
                == cs
                == reference(p, monic, value, e)
                == _PolynomialQuotient(p, m).power(value, e)
            )
            assert trace == events and rounds == cs_rounds and calls == cs_calls
            assert sum(item["kind"] == "div-inverse" for item in trace) == calls
            totals["acceptedPowers"] += 1
            totals["zeroExponents"] += not e
            totals["rounds"] += rounds
            totals["multiplications"] += calls
            totals["manualScalarInversesPerHost"] += calls
            totals["finalSquares"] += bool(e)
            totals["pythonProjectedCost"] += work
            totals["csharpProjectedCost"] += cs_work
            replies.append(
                dict(rejected=False, values=list(map(str, cs)), events=cs_events)
            )
        expected.append(replies)
    work = ROOT / "outputs/research/mathematics/schoof-reference-power-host"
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
        raise AssertionError("Reference power output shape mismatch")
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
        csharpPairNegativeChecks=2,
        csharpPairZeroNoArithmetic=True,
        scope="Pure deterministic standalone polynomial powers. Original Python/C# functions, exact source-instrumented copies and independent complete cost models agree on every exponent, normalized product, manual scalar inverse, quotient, remainder and final array. Canonical nonmonic and constant moduli, arbitrary signed/unreduced bases, zero/negative exponents, both native convolution policies and final unused squares are included. Every returned array also agrees with independent schoolbook power/reduction and the cached route; Python built-in-inverse division is only an additional reference. Complete multiplication/power projections obey the Lean budgets, charging the manual leading inverse on every division. A separate exact-source C# pair-power domain check traps all arithmetic and checks negative rejection and zero identity; positive pair/Frobenius composition remains separate. No protocol, probability, compiler, allocation or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-reference-power-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print("PASS", totals)


if __name__ == "__main__":
    entrypoint(main)
