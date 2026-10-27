"""Full deterministic polynomial factor/sign split and child-constructor checks."""

# Source slices intentionally preserve the production C# statements.
# ruff: noqa: E501
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from types import FunctionType, MethodType

import check_schoof_proper_split_work as proper
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import charge, source_slice

prepared, construction, primitive = (
    proper.prepared,
    proper.construction,
    proper.primitive,
)
euclid, schoof = proper.euclid, proper.schoof
MODULES = (
    "SchoofCoefficientGcdWork",
    "SchoofComputedSignInverse",
    "SchoofSelectedRootAlgebra",
    "SchoofWholeNormRefinement",
    "SchoofSelectedRootArrays",
    "SchoofSelectedRootWork",
    "SchoofSignRootValidation",
    "SchoofSignChildConstruction",
    "SchoofWholeNormSplitWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_whole_norm_work.py",)
        + proper.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def error_kind(message):
    table = (
        ("unit cannot", "unitRejected"),
        ("nonzero nilpotent in a linear", "linearNilpotentRejected"),
        ("nonzero nilpotent in a quadratic", "quadraticNilpotentRejected"),
        ("repeated y root", "repeatedRejected"),
        ("violates curve equation", "curveRejected"),
    )
    for marker, kind in table:
        if marker in message.lower():
            return kind
    raise AssertionError(message)


def python_split(trace=None):
    original = schoof._TorsionComponent.split
    namespace = dict(original.__globals__)
    if trace is not None:
        for name, tag in (("gcd", "G"), ("divide", "D"), ("multiply", "P")):
            actual = namespace[name]

            def wrapped(left, right, p, _actual=actual, _tag=tag):
                result = _actual(left, right, p)
                trace.extend(
                    [event(_tag + "-left", left), event(_tag + "-right", right)]
                )
                if _tag == "D":
                    trace.extend(
                        [
                            event("D-quotient", result[0]),
                            event("D-remainder", result[1]),
                        ]
                    )
                else:
                    trace.append(event(_tag + "-value", result))
                return result

            namespace[name] = wrapped
        actual_inverse = namespace["_polynomial_inverse_mod"]

        def inverse(value, modulus, p):
            trace.append(event("I-input", value))
            try:
                result = actual_inverse(value, modulus, p)
            except ZeroDivisionError:
                trace.append(event("I-reject", (1,)))
                raise
            trace.append(event("I-value", result))
            return result

        namespace["_polynomial_inverse_mod"] = inverse
    return FunctionType(
        original.__code__, namespace, original.__name__, original.__defaults__
    )


def python_call(ring, value, function):
    try:
        children = function(ring, value)
    except (AssertionError, ArithmeticError) as error:
        return dict(kind=error_kind(str(error)), children=[])
    if any(child.y_root is not None for child in children) and ring.y_root is None:
        kind = "signs"
    else:
        norm = ring._norm(value)  # Classification uses a separate plain observer below.
        kind = "coefficientFactors" if not norm else "normFactors"
    return dict(kind=kind, children=[proper.snapshot(child) for child in children])


def native_harness(work):
    project, config, _ = proper.native_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    original = source_slice(
        source, "    internal TorsionRing[] Split(", "    internal TorsionElement Add("
    )
    original = original.replace("TorsionRing[] Split(", "NativeRing[] CompleteSplit(")
    for name in ("common", "quotient", "yCommon"):
        for suffix in (", yRoot", ""):
            original = original.replace(
                f"new(prime, a, b, {name}{suffix})", f"SplitChild({name}, false)"
            )
    for name in ("root", "opposite"):
        original = original.replace(
            f"new(prime, a, b, _modulus, {name})",
            f"SplitSignChild(_modulus, {name}, false)",
        )
    original = original.replace(
        "return [SplitChild(common, false)",
        '_completeKind="normFactors"; return [SplitChild(common, false)',
    )
    original = original.replace(
        "return [SplitChild(yCommon, false)",
        '_completeKind="coefficientFactors"; return [SplitChild(yCommon, false)',
    )
    original = original.replace(
        "return [SplitSignChild(_modulus, root, false)",
        '_completeKind="signs"; return [SplitSignChild(_modulus, root, false)',
    )
    assert "new(prime" not in original
    observed = original.replace("CompleteSplit(", "ObservedCompleteSplit(").replace(
        "Norm(value)", "ObservedNorm(value)"
    )
    for old, new in (
        ("Gcd", "SplitGcd"),
        ("Div", "SplitDiv"),
        ("Mul", "SplitProduct"),
        ("Neg", "ObservedPolynomialNeg"),
        ("InverseMod", "ObservedNormInverse"),
    ):
        observed = observed.replace("_polys." + old + "(", new + "(")
    observed = observed.replace(
        "ObservedNormInverse(value.TimesY, _modulus)",
        "ObservedNormInverse(value.TimesY)",
    )
    observed = re.sub(r"\bPMul\(", "ObservedPMul(", observed)
    observed = re.sub(r"\bF\b", "ObservedF", observed)
    observed = observed.replace(", false)", ", true)")
    extra = r"""
private string _completeKind="";
private NativeRing SplitSignChild(BigInteger[] modulus,BigInteger[] root,bool observed){NativeRing child=new(_polys.Prime,modulus,observed);child.Configure(a,b);child.SetRoot(root);return child;}
private static string SplitError(string message){string m=message.ToLowerInvariant();if(m.Contains("unit cannot"))return "unitRejected";if(m.Contains("nonzero nilpotent in a linear"))return "linearNilpotentRejected";if(m.Contains("nonzero nilpotent in a quadratic"))return "quadraticNilpotentRejected";if(m.Contains("repeated y root"))return "repeatedRejected";if(m.Contains("violates curve equation"))return "curveRejected";throw new Exception(message);}
internal object CallCompleteSplit(TorsionElement value,bool observed){try{var children=observed?ObservedCompleteSplit(value):CompleteSplit(value);return new{kind=_completeKind,children=children.Select(c=>c.SplitSnapshot(observed)).ToArray()};}catch(InvalidOperationException error){return new{kind=SplitError(error.Message),children=Array.Empty<object>()};}catch(ArithmeticException error){return new{kind=SplitError(error.Message),children=Array.Empty<object>()};}}
"""
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(marker, original + observed + extra + marker)
    path.write_text(code, encoding="utf8")
    program = (
        (work / "Program.cs")
        .read_text(encoding="utf8")
        .replace("CallFactorPrefix(value,", "CallCompleteSplit(value,")
    )
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256((code + program).encode()).hexdigest()


def child_model(machine, raw, root, a, b):
    output, work, _, _, _, accepted = construction.complete_model(
        machine.p, raw, a, b, root, 0, machine.csharp
    )
    assert accepted
    machine.trace.extend(output["events"])
    initial = output["initial"]
    assert len(raw) <= machine.width and len(root or ()) <= machine.width
    return {key: initial[key] for key in ("modulus", "root", "cache", "ready")} | {
        "units": 0
    }, work - charge(0, 2) - 3


def model(fixture, csharp):
    answer = proper.model(fixture, csharp)
    if answer["result"]["kind"] != "whole":
        if answer["result"]["kind"] == "proper":
            answer["result"]["kind"] = "normFactors"
        return answer | dict(secondGcd=False, explicitSquare=False, domain=False)
    p, raw, a, b, root, value, _ = fixture
    parent = answer["parent"]
    m = tuple(map(int, parent["modulus"]))
    norm = next(
        e["values"] for e in reversed(answer["events"]) if e["kind"] == "G-left"
    )
    assert not norm
    if parent["root"] is not None:
        answer["result"] = dict(kind="linearNilpotentRejected", children=[])
        return answer | dict(secondGcd=False, explicitSquare=False, domain=False)
    machine = proper.SplitMachine(p, m, (b, a, 0, 1), csharp)
    machine.h = max(
        p.bit_length(),
        abs(a).bit_length(),
        abs(b).bit_length(),
        *(abs(v).bit_length() for v in raw + (root or ())),
    )
    machine.width = max(4, len(raw), len(root or ()))
    machine.cache = tuple(map(int, parent["cache"]))
    machine.f = primitive.pair.reduction(p, m, (b, a, 0, 1), (1,), csharp)[0]
    machine.trace = list(answer["events"])
    recorder = euclid.Recorder(p, value[1], m, True, True, not csharp)
    common = euclid.reference(recorder, value[1], m)
    recorder.done(True)
    mul, _, _, div, compare = euclid.budgets(machine.h, len(m))
    second_bound = (
        len(m) * (div + 2)
        + euclid.inverse_budget(machine.h)
        + mul
        + 8
        + 2 * compare
        + 16
    )
    second_work = (
        recorder.cost
        + 2
        + primitive.comparison(common, (1,))
        + (0 if common == (1,) else primitive.comparison(common, m))
        + (12 if common == (1,) else 16)
    )
    assert second_work <= second_bound
    machine.trace.extend(
        [event("G-left", value[1]), event("G-right", m), event("G-value", common)]
    )
    derivative = euclid.normalize(tuple(i * c for i, c in enumerate(m) if i), p)
    domain = (
        value != ((), ())
        and euclid.gcd(m, derivative, p) == (1,)
        and euclid.gcd(m, euclid.normalize((b, a, 0, 1), p), p) == (1,)
        and p != 2
    )
    explicit_square = False
    children = []
    if common != (1,):
        if common == m:
            kind = "quadraticNilpotentRejected"
        else:
            kind = "coefficientFactors"
            validator = euclid.Recorder(p, value[1], m, True, True, not csharp)
            quotient, remainder = validator.div(m, common)
            product = validator.mul(common, quotient)
            norm_quotient, norm_remainder = validator.div(value[1], common)
            assert not remainder and not norm_remainder and product == m
            assert 1 < len(common) < len(m) and 1 < len(quotient) < len(m)
            machine.trace.extend(
                [
                    event("D-left", m),
                    event("D-right", common),
                    event("D-quotient", quotient),
                    event("D-remainder", ()),
                    event("P-left", common),
                    event("P-right", quotient),
                    event("P-value", product),
                    event("D-left", value[1]),
                    event("D-right", common),
                    event("D-quotient", norm_quotient),
                    event("D-remainder", ()),
                ]
            )
            validation = (
                validator.cost
                + primitive.comparison(product, m)
                + charge(common[-1], p)
                + charge(quotient[-1], p)
                + 32
            )
            assert (
                validation
                <= 2 * div + mul + compare + 2 * (2 * machine.h + 1) ** 2 + 32
            )
            for factor in (common, quotient):
                child, _ = child_model(machine, factor, None, a, b)
                children.append(child)
    else:
        negative = machine.neg(value[0]) if csharp else None
        inverse = machine.invert(value[1])
        assert inverse is not None
        if not csharp:
            negative = machine.neg(value[0])
        selected = machine.mul(negative, inverse)
        opposite = machine.neg(selected)
        core_work = machine.work + primitive.comparison(selected, opposite) + 12
        core_bound = (
            primitive.inverse_budget(machine.h, len(m) - 1)
            + 2 * primitive.neg_budget(machine.h, machine.width)
            + primitive.pair.mul_budget(machine.h, len(m) - 1, machine.width)
            + euclid.budgets(machine.h, machine.width)[4]
            + 12
        )
        assert core_work <= core_bound
        if selected == opposite:
            kind = "repeatedRejected"
        else:
            explicit_square = csharp
            before = machine.work
            accepted = True
            if csharp:
                square = machine.mul(selected, selected)
                cubic = machine.load()
                accepted = square == cubic
                square_work = (
                    machine.work - before + primitive.comparison(square, cubic) + 8
                )
                square_bound = (
                    primitive.pair.mul_budget(machine.h, len(m) - 1, machine.width)
                    + euclid.budgets(machine.h, machine.width)[4]
                    + 10
                )
                assert square_work <= square_bound
            kind = "signs" if accepted else "curveRejected"
            if accepted:
                for ordinate in (selected, opposite):
                    child, _ = child_model(machine, m, ordinate, a, b)
                    children.append(child)
    assert not domain or kind in ("coefficientFactors", "signs")
    answer.update(
        result=dict(kind=kind, children=children),
        events=machine.trace,
        parent=parent
        | dict(cache=list(map(str, machine.cache)), ready=machine.f is not None),
        secondGcd=True,
        explicitSquare=explicit_square,
        domain=domain,
    )
    return answer


def cases():
    yield from proper.cases()
    for p in (5, 17, 257):
        m = (2 % p, -3 % p, 1)
        g = (1, 1)
        for v in ((1,), (2,), (-1 % p, 1)):
            u = euclid.divide(euclid.multiply(v, g, p), m, p)[1]
            for sign in (1, -1):
                signed = euclid.multiply((sign % p,), u, p)
                for warm in (False, True):
                    yield p, m, -2, 5, None, (signed, v), warm
    for k in (48, 49, 50):
        p = 257
        g = (2,) + (0,) * (k - 1) + (1,)
        cubic = (3, 2, 0, 1)
        m = euclid.add(euclid.multiply(g, g, p), euclid.negate(cubic, p), p)
        assert euclid.gcd(m, cubic, p) == (1,)
        for warm in (False, True):
            yield p, m, 2, 3, None, (euclid.negate(g, p), (1,)), warm
    # Deliberately outside squarefreeness/cubic-unit domain: reached rejection prefixes.
    for root in (None, ()):
        for warm in (False, True):
            yield 5, (0, 0, 1), 0, 0, root, ((0, 1), ()), warm
    for warm in (False, True):
        yield 5, (0, 1), 0, 0, None, ((), (1,)), warm


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-whole-norm-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = native_harness(work)
    fixtures = list(cases())
    matrix, replies = work / "cases.json", work / "replies.json"
    matrix.write_text(
        json.dumps(
            [
                [
                    str(p),
                    list(map(str, raw)),
                    str(a),
                    str(b),
                    None if root is None else list(map(str, root)),
                    list(map(str, value[0])),
                    list(map(str, value[1])),
                    warm,
                ]
                for p, raw, a, b, root, value, warm in fixtures
            ]
        ),
        encoding="utf8",
    )
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/NewtonCacheWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    counts = {host: Counter() for host in ("python", "csharp")}
    children_count, second, squares, domains, precision = (
        Counter(),
        Counter(),
        Counter(),
        Counter(),
        Counter(),
    )
    for fixture, response in zip(fixtures, native, strict=True):
        p, raw, a, b, root, value, warm = fixture
        plain = schoof._TorsionComponent(p, a, b, raw, root)
        observed, accepted = prepared.observed_constructor(p, raw, a, b, root)
        assert accepted

        def child(ring, modulus, y_root=None, _p=p, _a=a, _b=b):
            actual, ok = prepared.observed_constructor(
                _p, modulus, _a, _b, ring.y_root if ring.y_root is not None else y_root
            )
            assert ok
            ring.trace.extend(actual.trace)
            return actual

        observed._child = MethodType(child, observed)
        for ring in (plain, observed):
            if warm:
                ring._norm(value)
        expected = python_call(plain, value, python_split())
        # Classify with the plain ring; do not introduce a second observed norm call.
        try:
            kids = python_split(observed.trace)(observed, value)
            actual = dict(
                kind=expected["kind"], children=[proper.snapshot(c) for c in kids]
            )
        except (AssertionError, ArithmeticError) as error:
            actual = dict(kind=error_kind(str(error)), children=[])
        assert expected == actual, fixture
        models = {host: model(fixture, host == "csharp") for host in counts}
        for host, answer in models.items():
            result = actual if host == "python" else response["result"]
            events = observed.trace if host == "python" else response["events"]
            parent = (
                proper.snapshot(observed) if host == "python" else response["parent"]
            )
            assert answer["result"] == result, (host, fixture, answer["result"], result)
            mismatch = next(
                (
                    i
                    for i, (x, y) in enumerate(
                        zip(answer["events"], events, strict=False)
                    )
                    if x != y
                ),
                min(len(answer["events"]), len(events)),
            )
            assert answer["events"] == events, (
                host,
                fixture,
                mismatch,
                answer["events"][mismatch : mismatch + 3],
                events[mismatch : mismatch + 3],
            )
            assert answer["parent"] == parent, (host, fixture, answer["parent"], parent)
            counts[host][result["kind"]] += 1
            children_count[host] += len(result["children"])
            second[host] += answer["secondGcd"]
            squares[host] += answer["explicitSquare"]
            domains[host] += answer["domain"]
            precision[host] = max(precision[host], len(parent["cache"]))
    assert all(
        all(
            counts[host][kind]
            for kind in (
                "normFactors",
                "coefficientFactors",
                "signs",
                "unitRejected",
                "linearNilpotentRejected",
                "quadraticNilpotentRejected",
                "repeatedRejected",
            )
        )
        and domains[host]
        and precision[host] >= 96
        for host in counts
    )
    assert squares["python"] == 0 and squares["csharp"] == counts["csharp"]["signs"]
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == pin
        for name, pin in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerLanguage=len(fixtures),
        sourceSha256=pins,
        nativeSourceSha256=native_hash,
        resultKinds={host: dict(values) for host, values in counts.items()},
        childConstructors=dict(children_count),
        secondGcdCalls=dict(second),
        explicitSquareChecks=dict(squares),
        wholeNormDomainAccepted=dict(domains),
        maximumCachePrecision=dict(precision),
        scope="Full original/instrumented polynomial factor/sign split in both languages, all exact norm/gcd/inverse/product/constructor calls and parent/child state. Independent manual reports cover both proper-factor branches, computed sign inverse, selected/opposite roots, CSharp explicit square validation and both actual child constructors. Rejection fixtures lie outside the stated squarefree/cubic-unit mathematical domain. Complete retry trees and full counter/asymptotic composition remain open.",
    )
    (ROOT / "docs/benchmarks/schoof-whole-norm-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
