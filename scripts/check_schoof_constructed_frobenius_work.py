"""Fresh constructor-to-Frobenius source checks and complete signed costs."""

# Literal native source slices preserve source formatting.
# ruff: noqa: E501
from __future__ import annotations

import inspect
import json
import textwrap
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_cached_power_work import bit_budget, mul_budget
from check_schoof_euclid_work import budgets, inverse_budget, inverse_cost
from check_schoof_fast_reducer_work import product_model
from check_schoof_frobenius_work import (
    SOURCES as FROBENIUS_SOURCES,
)
from check_schoof_frobenius_work import (
    ComponentObserve,
    Model,
    PolyObserve,
    encode,
    projection_budget,
    reduce_budget,
)
from check_schoof_frobenius_work import (
    harness as frobenius_harness,
)
from check_schoof_newton_cache_work import command, event
from check_schoof_pair_power_work import miss_budget
from check_schoof_quotient_work import charge, source_slice

from Python.Set8.schoof import _PolynomialQuotient, _TorsionComponent, _TorsionRing

MODULES = (
    "SchoofModulusConstructionWork",
    "SchoofPreparedInitializationWork",
    "SchoofSignedFrobeniusEntryWork",
    "SchoofConstructedFrobeniusWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_constructed_frobenius_work.py",)
        + FROBENIUS_SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def comparison_cost(left, right):
    return (
        sum(
            charge(left[i] if i < len(left) else 0, right[i] if i < len(right) else 0)
            + 3
            for i in range(max(len(left), len(right)))
        )
        + len(left)
        + len(right)
        + 4
    )


def initialization_budget(csharp, h, d, width):
    if csharp:
        return 12
    return (
        3 * reduce_budget(h, d, width)
        + miss_budget(h, d, width)
        + mul_budget(h, d, width)
        + width * ((2 * h + 1) ** 2 + 5)
        + 4
        + 22
    )


def entry_budget(h, d, width, bits):
    power = (
        bits * (2 * mul_budget(h, d, width) + bit_budget(bits)) + (bits + 1) ** 2 + 3
    )
    call = (
        reduce_budget(h, d, width)
        + 4 * power
        + mul_budget(h, d, width)
        + 2 * projection_budget(h, d, width)
        + (bits + 2) ** 2
        + 2 * (bits + 3) ** 2
        + 9
        + 14
    )
    reject = reduce_budget(h, d, width) + (bits + 3) ** 2 + (bits + 1) ** 2 + 5
    return max(call, reject)


def complete_model(p, raw, a, b, root, field, csharp):
    width = max(4, len(raw), len(root or ()))
    height = max(
        p.bit_length(),
        abs(a).bit_length(),
        abs(b).bit_length(),
        *(abs(x).bit_length() for x in raw + (root or ())),
    )
    inv = pow(raw[-1], -1, p)
    m = tuple(x * inv % p for x in raw)
    assert m[-1] == 1 and len(m) == len(raw)
    prefix = [
        event("scalar-inverse-input", (raw[-1], p)),
        event("scalar-inverse-value", (inv,)),
    ]
    norm_work = inverse_cost(raw[-1], p)
    if csharp:
        actual, cost, _ = product_model(p, raw, (inv,), True)
        assert actual == m
        prefix.extend(
            [
                event("constructor-mul-input", raw),
                event("constructor-inverse", (inv,)),
                event("constructor-output", m),
            ]
        )
        norm_work += cost
    else:
        prefix.append(event("constructor-output", m))
        norm_work += sum(charge(x, inv) + charge(x * inv, p) + 4 for x in raw) + 1
    norm_work += len(raw) + 6
    map_bound = width * ((2 * height + 1) ** 2 + (3 * height + 1) ** 2 + 4) + 1
    norm_bound = (
        inverse_budget(height)
        + (2 * height + 1) ** 2
        + (budgets(height, width)[0] if csharp else map_bound)
        + width
        + 6
    )
    assert norm_work <= norm_bound
    model = Model(p, m, a, b, (1,), None, root, (), csharp, height, width)
    accepted = True
    stored_a = ()
    if csharp:
        init_work = 12
    else:
        model.x = model.reduce((0, 1))
        model.f = model.reduce((b, a, 0, 1))
        model.work += 1  # Store the eager cubic in the initialization slot.
        stored_a = model.reduce((a,))
        if root is None:
            model.work += 12
        else:
            model.root = model.reduce(root)
            square = model.mul(model.root, model.root)
            model.trace.extend([event("f-miss", (0,)), event("f-value", model.f)])
            accepted = square == model.f
            model.work += comparison_cost(square, model.f) + 20
        init_work = model.work
        model.work = 0
    assert init_work <= initialization_budget(csharp, height, len(m) - 1, width)
    initial = dict(
        accepted=accepted,
        modulus=list(map(str, m)),
        cache=list(map(str, model.cache)),
        ready=model.f is not None,
        x=list(map(str, model.x)),
        curveA=list(map(str, stored_a)),
        root=None if model.root is None else list(map(str, model.root)),
    )
    prefix += model.trace
    model.trace = []
    images = None
    if accepted:
        if field % 2 == 0:
            model.work = charge(field, 2) + 3
        elif field < 0:
            if csharp:
                model.reduce((0, 1))
            else:
                model.work += 2
            model.work += charge(field, 2) + 3 + charge(field, 0) + 2
        else:
            images = model.frobenius(field)
    full_work = norm_work + init_work + model.work
    potential = miss_budget(height, len(m) - 1, width) if model.f is None else 0
    bound = (
        norm_bound
        + initialization_budget(csharp, height, len(m) - 1, width)
        + entry_budget(height, len(m) - 1, width, abs(field).bit_length())
        + (miss_budget(height, len(m) - 1, width) if csharp else 0)
    )
    assert full_work + potential <= bound
    expected = dict(
        initial=initial,
        rejected=images is None,
        images=[] if images is None else encode(images),
        cache=list(map(str, model.cache)),
        ready=model.f is not None,
        events=prefix + model.trace,
    )
    assert (images is not None) == (accepted and field >= 0 and field % 2 == 1)
    return expected, full_work, height, width, model, accepted


def observed_python(p, raw, a, b, root, field):
    trace = []
    original_init = _PolynomialQuotient.__init__
    namespace = dict(original_init.__globals__)
    inverse_fn = namespace["inverse"]

    def inverse(value, modulus):
        trace.append(event("scalar-inverse-input", (value, modulus)))
        out = inverse_fn(value, modulus)
        trace.append(event("scalar-inverse-value", (out,)))
        return out

    namespace["inverse"] = inverse
    exec(
        compile(
            textwrap.dedent(inspect.getsource(original_init)),
            "<observed quotient constructor>",
            "exec",
        ),
        namespace,
    )
    copied = namespace["__init__"]

    def factory(prime, values):
        polys = _PolynomialQuotient.__new__(_PolynomialQuotient)
        copied(polys, prime, values)
        trace.append(event("constructor-output", polys.modulus))
        return PolyObserve(polys, trace)

    context = _TorsionRing.__init__.__globals__
    original_class = context["_PolynomialQuotient"]
    observed = ComponentObserve.__new__(ComponentObserve)
    observed.trace = trace
    accepted = True
    context["_PolynomialQuotient"] = factory
    try:
        try:
            ComponentObserve.__init__(observed, p, a, b, raw, root)
        except ArithmeticError:
            accepted = False
    finally:
        context["_PolynomialQuotient"] = original_class
    polys = observed.polys.polys
    initial = dict(
        accepted=accepted,
        modulus=list(map(str, polys.modulus)),
        cache=list(map(str, polys._reverse_inverse)),
        ready=True,
        x=list(map(str, observed.x[0])),
        curveA=list(map(str, observed.a[0])),
        root=None if observed.y_root is None else list(map(str, observed.y_root)),
    )
    images = None
    if accepted:
        try:
            images = observed.frobenius_points(field)
        except ValueError:
            pass
    # Independently run the unchanged original constructors and entry.
    plain = _TorsionComponent.__new__(_TorsionComponent)
    plain_accepted = True
    try:
        _TorsionComponent.__init__(plain, p, a, b, raw, root)
    except ArithmeticError:
        plain_accepted = False
    plain_images = None
    if plain_accepted:
        try:
            plain_images = plain.frobenius_points(field)
        except ValueError:
            pass
    assert (
        plain_accepted == accepted
        and plain_images == images
        and plain.polys._reverse_inverse == polys._reverse_inverse
    )
    return dict(
        initial=initial,
        rejected=images is None,
        images=[] if images is None else encode(images),
        cache=list(map(str, polys._reverse_inverse)),
        ready=True,
        events=trace,
    )


def harness(work):
    project, config, _ = frobenius_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    original = (
        "internal NativeRing(BigInteger p,BigInteger[] m){_polys=new(p);_modulus=m;}"
    )
    assert code.count(original) == 1
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    field = source_slice(
        source,
        "    private readonly BigInteger[] _modulus =",
        "    private BigInteger[] _reverseInverse",
    )
    expr = (
        field.split("=", 1)[1]
        .strip()
        .removesuffix(";")
        .replace("prime", "p")
        .replace("divisionPolynomial", "m")
    )
    # Keep the original initializer expression, changing only parameter names.
    observed_expr = expr.replace(
        "NumberTheory.Inverse(", "NumberTheory.ObservedScalarInverse("
    ).replace(".Mul(", ".ObservedConstructorMultiply(")
    ctor = (
        "internal NativeRing(BigInteger p,BigInteger[] m,bool observe=false){_polys=new(p);if(observe){_modulus="
        + observed_expr
        + ";}else{_modulus="
        + expr
        + ";}}\ninternal BigInteger[] Modulus=>_modulus;"
    )
    code = code.replace(original, ctor)
    marker = "}\ninternal sealed class NativeRing"
    assert code.count(marker) == 1
    method = """internal BigInteger[] ObservedConstructorMultiply(BigInteger[] left,BigInteger[] right){Observe.Put("constructor-mul-input",left);Observe.Put("constructor-inverse",right);BigInteger[] result=Mul(left,right);Observe.Put("constructor-output",result);return result;}
"""
    code = code.replace(marker, method + marker)
    number_source = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    inverse = source_slice(
        number_source,
        "    public static BigInteger Inverse(",
        "    public static BigInteger GcdManual(",
    )
    inverse += """internal static BigInteger ObservedScalarInverse(BigInteger value,BigInteger modulus){Observe.Put("scalar-inverse-input",new[]{value,modulus});BigInteger result=Inverse(value,modulus);Observe.Put("scalar-inverse-value",new[]{result});return result;}
"""
    marker = "internal static class NumberTheory{\n"
    assert code.count(marker) == 1
    code = code.replace(marker, marker + inverse)
    path.write_text(code, encoding="utf8")
    program = """using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
static BigInteger[] Values(JsonElement v)=>v.EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
static string[] Text(BigInteger[] v)=>v.Select(x=>x.ToString()).ToArray();
static string[][] Element(TorsionElement v)=>[Text(v.Constant),Text(v.TimesY)];
static string[][][] Point(TorsionPoint v)=>[Element(v.X),Element(v.Y),Element(v.Z)];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[2].GetString()!),b=BigInteger.Parse(row[3].GetString()!),field=BigInteger.Parse(row[5].GetString()!);
 BigInteger[] raw=Values(row[1]);BigInteger[]? root=row[4].ValueKind==JsonValueKind.Null?null:Values(row[4]);
 NativeRing plain=new(p,raw);Observe.Events=[];NativeRing observed=new(p,raw,true);
 foreach(NativeRing ring in new[]{plain,observed}){ring.Configure(a,b);ring.SetRoot(root);}
 if(!plain.Modulus.SequenceEqual(observed.Modulus))throw new Exception("Constructor instrumentation mismatch");
 var initial=new{accepted=true,modulus=Text(observed.Modulus),cache=Text(observed.PlainCache),ready=observed.ObservedReady,x=Array.Empty<string>(),curveA=Array.Empty<string>(),root=root is null?null:Text(root)};
 (TorsionPoint First,TorsionPoint Second) x=default,y=default;bool r=false,s=false;
 try{x=plain.FrobeniusPoints(field);}catch(ArgumentException){r=true;}
 try{y=observed.ObservedFrobeniusPoints(field);}catch(ArgumentException){s=true;}
 string[][][][] images=s?[]:[Point(y.First),Point(y.Second)];
 if(r!=s||(!s&&JsonSerializer.Serialize(new[]{Point(x.First),Point(x.Second)})!=JsonSerializer.Serialize(images))||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady)throw new Exception("Frobenius instrumentation mismatch");
 results.Add(new{initial,rejected=s,images,cache=Text(observed.PlainCache),ready=observed.ObservedReady,events=Observe.Events});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256(code.encode()).hexdigest()


def cases():
    for p in (17, 257):
        for d in (0, 1, 7, 95, 96, 97):
            monic = tuple((i * i + 3 * i + 5) % p for i in range(d)) + (1,)
            for lead in (1, -3, p + 2):
                raw = tuple(
                    x * lead + p * (-1) ** i for i, x in enumerate(monic[:-1])
                ) + (lead,)
                yield p, raw, -p + 3, 2 * p - 4, None, False
        for k in (2, 49):
            a, b = 3, -4
            monic = [0] * (2 * k + 1)
            monic[0] = -b
            monic[1] = -a
            monic[3] = -1
            monic[-1] = 1
            raw = tuple(-3 * x + p * (-1) ** i for i, x in enumerate(monic[:-1])) + (
                -3,
            )
            for sign in (-1, 1):
                root = [0] * (len(monic) + 3)
                root[k] = sign
                for i, x in enumerate(monic):
                    root[i + 3] += x
                yield p, raw, a, b, tuple(root), False
            yield p, raw, a, b, (2,), True
    p = 2**127 - 1
    yield p, (-3 * 2**256 + 5, -3), -3, 5, None, False
    yield p, (3 * 2**256 + 5, p + 2), -3, 5, None, False
    yield 2, (0, -1), 1, -1, None, False


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    matrix, expected = [], []
    totals = dict(
        originalModuli=0,
        fullCalls=0,
        nonmonicModuli=0,
        rootComponents=0,
        invalidRootComponents=0,
        pythonInitializationRejects=0,
        pythonReturnedImages=0,
        csharpReturnedImages=0,
        negativeOddFields=0,
        evenFields=0,
        pythonProjectedCost=0,
        csharpProjectedCost=0,
    )
    max_height = max_width = max_bits = 0
    for p, raw, a, b, root, invalid in cases():
        totals["originalModuli"] += 1
        totals["nonmonicModuli"] += raw[-1] % p != 1
        totals["rootComponents"] += root is not None
        totals["invalidRootComponents"] += invalid
        for field in (-1, 0, 1, p, -(2**129 + 1), 2**130):
            totals["fullCalls"] += 1
            totals["negativeOddFields"] += field < 0 and field % 2 == 1
            totals["evenFields"] += field % 2 == 0
            matrix.append(
                [
                    str(p),
                    list(map(str, raw)),
                    str(a),
                    str(b),
                    None if root is None else list(map(str, root)),
                    str(field),
                ]
            )
            py, py_cost, h, w, _, accepted = complete_model(
                p, raw, a, b, root, field, False
            )
            cs, cs_cost, _, _, _, _ = complete_model(p, raw, a, b, root, field, True)
            assert accepted != invalid
            assert observed_python(p, raw, a, b, root, field) == py
            if not invalid:
                assert py["images"] == cs["images"] and py["rejected"] == cs["rejected"]
            totals["pythonInitializationRejects"] += not accepted
            totals["pythonReturnedImages"] += not py["rejected"]
            totals["csharpReturnedImages"] += not cs["rejected"]
            totals["pythonProjectedCost"] += py_cost
            totals["csharpProjectedCost"] += cs_cost
            max_height = max(max_height, h)
            max_width = max(max_width, w)
            max_bits = max(max_bits, abs(field).bit_length())
            expected.append(cs)
    work = ROOT / "outputs/research/mathematics/schoof-constructed-frobenius-host"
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
    assert len(actual) == len(expected)
    for i, (x, y) in enumerate(zip(actual, expected, strict=True)):
        assert x == y, (i, x, y)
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
        maximumCoefficientBits=max_height,
        maximumWidth=max_width,
        maximumAbsoluteFieldBits=max_bits,
        scope="Pure deterministic fresh construction through signed Frobenius entry. Every request rebuilds its ring from the original signed nonmonic polynomial; no prepared values or cache are supplied. Exact original/instrumented Python constructors and alpha-renamed literal C# field initializer/source methods agree with independent normalization, eager/lazy preparation, root validation, rejection and complete state/cost models. Manual scalar inversion is checked against the independent modular inverse reference. The underlying separate powers also match manual schoolbook powers. Raw high coefficients, nonmonic/negative leading cells, root signs, long unreduced root representatives, both degree-96 branches, invalid Python root rejection, even rejection, negative-odd X-before-rejection and reused state within a call are included. C# stores invalid roots without a constructor check, matching the proved acceptance classification; cross-host image equality is claimed only on valid root inputs. Every full-call cost plus retained lazy-cubic potential obeys the universal Lean composed budget, including initialization rejection and signed rejection. Nonempty input and nonzero leading field cell are the mathematical constructor domain. No protocol, distribution, recovery, compiler, allocation or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-constructed-frobenius-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        "PASS",
        totals,
        "maxBits",
        max_height,
        "maxWidth",
        max_width,
        "maxFieldBits",
        max_bits,
    )


if __name__ == "__main__":
    entrypoint(main)
