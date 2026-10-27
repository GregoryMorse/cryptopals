"""Pure polynomial split prefixes, proper factors and both child constructors."""

# Isolated source slices retain the production arithmetic statements.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import random
import textwrap
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from types import MethodType

import check_schoof_prepared_attempt_work as prepared
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import charge, source_slice

construction, primitive = prepared.construction, prepared.primitive
euclid, schoof = primitive.euclid, prepared.schoof
MODULES = (
    "SchoofNormQuotientModel",
    "SchoofSignedTraceOperands",
    "SchoofSplitGcdPrefix",
    "SchoofSignedSplitRefinement",
    "SchoofComputedFactor",
    "SchoofFactorValidationWork",
    "SchoofFactorChildConstruction",
    "SchoofProperSplitWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_proper_split_work.py",)
        + prepared.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def python_prefix(trace=None):
    """Stop exactly before the full-norm branch, which remains a later gate."""
    original = schoof._TorsionComponent.split
    tree = ast.parse(textwrap.dedent(inspect.getsource(original)))
    body = tree.body[0].body
    stop = next(
        i
        for i, node in enumerate(body)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Name)
        and node.test.id == "norm"
    )
    tree.body[0].body = body[:stop] + [ast.Return(ast.Constant(None))]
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
    exec(
        compile(
            ast.fix_missing_locations(tree), "<original proper-factor branch>", "exec"
        ),
        namespace,
    )
    return namespace["split"]


def snapshot(ring):
    return dict(
        modulus=list(map(str, ring.polys.modulus)),
        root=None if ring.y_root is None else list(map(str, ring.y_root)),
        cache=list(map(str, ring.polys._reverse_inverse)),
        ready=True,
        units=len(getattr(ring._known_units, "entries", ring._known_units)),
    )


def python_call(ring, function):
    try:
        children = function(ring, ring._split_value)
    except AssertionError as error:
        assert "unit cannot" in str(error)
        return dict(kind="unitRejected", children=[])
    return dict(
        kind="whole" if children is None else "proper",
        children=[] if children is None else [snapshot(child) for child in children],
    )


def native_harness(work):
    project, config, _ = prepared.native_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    original = source_slice(
        source, "    internal TorsionRing[] Split(", "        if (norm.Length != 0)"
    )
    original = original.replace("TorsionRing[] Split(", "NativeRing[]? FactorPrefix(")
    original = original.replace(
        "new(prime, a, b, common, yRoot)", "SplitChild(common, false)"
    )
    original = original.replace(
        "new(prime, a, b, quotient, yRoot)", "SplitChild(quotient, false)"
    )
    original += "        return null;\n    }\n"
    assert "new(prime" not in original
    observed = original.replace("FactorPrefix(", "ObservedFactorPrefix(")
    observed = observed.replace("Norm(value)", "ObservedNorm(value)")
    for actual, replacement in (
        ("Gcd", "SplitGcd"),
        ("Div", "SplitDiv"),
        ("Mul", "SplitProduct"),
    ):
        observed = observed.replace("_polys." + actual + "(", replacement + "(")
    observed = observed.replace("SplitChild(common, false)", "SplitChild(common, true)")
    observed = observed.replace(
        "SplitChild(quotient, false)", "SplitChild(quotient, true)"
    )
    extra = r"""
private BigInteger[] SplitGcd(BigInteger[] l,BigInteger[] r){var v=_polys.Gcd(l,r);Observe.Put("G-left",l);Observe.Put("G-right",r);Observe.Put("G-value",v);return v;}
private (BigInteger[] Quotient,BigInteger[] Remainder) SplitDiv(BigInteger[] l,BigInteger[] r){var v=_polys.Div(l,r);Observe.Put("D-left",l);Observe.Put("D-right",r);Observe.Put("D-quotient",v.Quotient);Observe.Put("D-remainder",v.Remainder);return v;}
private BigInteger[] SplitProduct(BigInteger[] l,BigInteger[] r){var v=_polys.Mul(l,r);Observe.Put("P-left",l);Observe.Put("P-right",r);Observe.Put("P-value",v);return v;}
private NativeRing SplitChild(BigInteger[] modulus,bool observed){NativeRing child=new(_polys.Prime,modulus,observed);child.Configure(a,b);child.SetRoot(yRoot);return child;}
internal object SplitSnapshot(bool observed)=>new{modulus=_modulus.Select(x=>x.ToString()).ToArray(),root=yRoot?.Select(x=>x.ToString()).ToArray(),cache=PlainCache.Select(x=>x.ToString()).ToArray(),ready=observed?ObservedReady:PlainReady,units=UnitCount};
internal object CallFactorPrefix(TorsionElement value,bool observed){try{var children=observed?ObservedFactorPrefix(value):FactorPrefix(value);return new{kind=children is null?"whole":"proper",children=children?.Select(c=>c.SplitSnapshot(observed)).ToArray()??[]};}catch(InvalidOperationException){return new{kind="unitRejected",children=Array.Empty<object>()};}}
"""
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(marker, original + observed + extra + marker)
    path.write_text(code, encoding="utf8")
    program = r"""
using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
static BigInteger[] V(JsonElement x)=>x.EnumerateArray().Select(v=>BigInteger.Parse(v.GetString()!)).ToArray();
List<object> replies=[];
foreach(var row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[2].GetString()!),b=BigInteger.Parse(row[3].GetString()!);
 BigInteger[] raw=V(row[1]);BigInteger[]? root=row[4].ValueKind==JsonValueKind.Null?null:V(row[4]);TorsionElement value=new(V(row[5]),V(row[6]));bool warm=row[7].GetBoolean();
 NativeRing plain=new(p,raw);Observe.Events=[];NativeRing observed=new(p,raw,true);
 foreach(var ring in new[]{plain,observed}){ring.Configure(a,b);ring.SetRoot(root);}
 if(warm){plain.PlainNorm(value);observed.TraceNorm(value);}
 object expected=plain.CallFactorPrefix(value,false),actual=observed.CallFactorPrefix(value,true);
 if(JsonSerializer.Serialize(expected)!=JsonSerializer.Serialize(actual)||!plain.PlainCache.SequenceEqual(observed.PlainCache))throw new Exception("factor instrumentation changed result");
 replies.Add(new{result=actual,parent=observed.SplitSnapshot(true),events=Observe.Events});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
"""
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256((code + program).encode()).hexdigest()


class SplitMachine(primitive.Machine):
    def load(self):
        missing = self.f is None
        result = super().load()
        if missing and self.csharp:
            self.trace[-1:-1] = [
                event("R-input", self.cubic),
                event("R-value", result),
                event("R-cache", self.cache),
            ]
        return result


def model(fixture, csharp):
    p, raw, a, b, root, value, warm = fixture
    initialized, initial_work, h, width, _, accepted = construction.complete_model(
        p, raw, a, b, root, 0, csharp
    )
    assert accepted
    initial_work -= charge(0, 2) + 3  # The sentinel makes no polynomial calls.
    m = tuple(map(int, initialized["initial"]["modulus"]))
    machine = SplitMachine(p, m, (b, a, 0, 1), csharp)
    machine.h, machine.width = h, width
    inherited_root = initialized["initial"]["root"]
    inherited_root = None if inherited_root is None else tuple(map(int, inherited_root))
    machine.cache = tuple(map(int, initialized["initial"]["cache"]))
    machine.f = None if csharp else machine.f
    machine.trace = list(initialized["events"])
    if warm:
        machine.norm(value)
    start_potential = (
        primitive.pair.miss_budget(h, len(m) - 1, width) if machine.f is None else 0
    )
    before = machine.work
    norm = machine.norm(value)
    recorder = euclid.Recorder(p, norm, m, True, True, not csharp)
    common = euclid.reference(recorder, norm, m)
    recorder.done(True)
    mul, _, _, div, compare = euclid.budgets(h, len(m))
    gcd_bound = len(m) * (div + 2) + euclid.inverse_budget(h) + mul + 8
    gcd_work = recorder.cost + 2
    assert gcd_work <= gcd_bound
    machine.trace.extend(
        [event("G-left", norm), event("G-right", m), event("G-value", common)]
    )
    first = primitive.comparison(common, (1,))
    second = 0 if common == (1,) else primitive.comparison(common, m)
    prefix_work = (
        machine.work
        - before
        + gcd_work
        + first
        + second
        + (8 if common == (1,) else 12)
    )
    prefix_bound = (
        primitive.norm_budget(h, len(m) - 1, width) + gcd_bound + 2 * compare + 12
    )
    end_potential = (
        primitive.pair.miss_budget(h, len(m) - 1, width) if machine.f is None else 0
    )
    assert prefix_work + end_potential <= prefix_bound + start_potential
    children = []
    kind = "unitRejected" if common == (1,) else "whole" if common == m else "proper"
    validation_work = 0
    if kind == "proper":
        validator = euclid.Recorder(p, norm, m, True, True, not csharp)
        quotient, remainder = validator.div(m, common)
        product = validator.mul(common, quotient)
        _, norm_remainder = validator.div(norm, common)
        assert not remainder and not norm_remainder and product == m
        assert 1 < len(common) < len(m) and 1 < len(quotient) < len(m)
        assert common[-1] % p and quotient[-1] % p
        assert len(common) + len(quotient) == len(m) + 1
        machine.trace.extend(
            [
                event("D-left", m),
                event("D-right", common),
                event("D-quotient", quotient),
                event("D-remainder", ()),
                event("P-left", common),
                event("P-right", quotient),
                event("P-value", product),
                event("D-left", norm),
                event("D-right", common),
                event("D-quotient", validator.events[-1]["c"]),
                event("D-remainder", ()),
            ]
        )
        validation_work = (
            validator.cost
            + primitive.comparison(product, m)
            + charge(common[-1], p)
            + charge(quotient[-1], p)
            + 32
        )
        validation_bound = 2 * div + mul + compare + 2 * (2 * h + 1) ** 2 + 32
        assert validation_work <= validation_bound
        for child in (common, quotient):
            output, child_work, _, _, child_machine, ok = construction.complete_model(
                p, child, a, b, inherited_root, 0, csharp
            )
            assert ok
            child_work -= charge(0, 2) + 3
            machine.trace.extend(output["events"])
            initial = output["initial"]
            children.append(
                {key: initial[key] for key in ("modulus", "root", "cache", "ready")}
                | {"units": 0}
            )
            assert max(len(child), len(root or ())) <= width
            assert len(child_machine.m) - 1 < len(m) - 1
            assert child_work >= 12  # Both normalizations/initializations execute.
    return dict(
        result=dict(kind=kind, children=children),
        events=machine.trace,
        parent=dict(
            modulus=list(map(str, m)),
            root=initialized["initial"]["root"],
            cache=list(map(str, machine.cache)),
            ready=machine.f is not None,
            units=0,
        ),
        prefixWork=prefix_work,
        validationWork=validation_work,
        initialWork=initial_work,
    )


def cases():
    rng = random.Random(0x5C400F)
    for p in (5, 17, 257):
        for degree in (2, 3, 5, 9):
            for _ in range(5):
                left = tuple(rng.randrange(p) for _ in range(degree // 2)) + (1,)
                right = tuple(rng.randrange(p) for _ in range(degree - degree // 2)) + (
                    1,
                )
                raw = euclid.multiply(left, right, p)
                for value in ((left, ()), (left, left), ((1,), ()), ((), ())):
                    for warm in (False, True):
                        yield p, raw, 2, 3, None, value, warm
        raw = (2 % p, -3 % p, 1)
        for extra in (0, 8, 100):
            root = euclid.add((1, 1), (0,) * extra + raw, p)
            for warm in (False, True):
                yield p, raw, -2, 5, root, ((-1 % p, 1), ()), warm
    for degree in (95, 96, 97):
        p = 257
        base = (p - 1,) + (0,) * (degree - 2) + (1,)
        raw = euclid.multiply(base, (p - 3, 1), p)
        for value in (((p - 3, 1), ()), (base, ()), ((1,), ()), ((), ())):
            for warm in (False, True):
                yield p, raw, 2, 3, None, value, warm


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-proper-split-work"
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
    children_count, precision, retained, signed, long_roots, wide_roots = (
        Counter(),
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
            ring._split_value = value
            if warm:
                ring._norm(value)
        expected = python_call(plain, python_prefix())
        actual = python_call(observed, python_prefix(observed.trace))
        assert actual == expected, fixture
        models = {host: model(fixture, host == "csharp") for host in counts}
        for host, answer in models.items():
            native_result = actual if host == "python" else response["result"]
            native_events = observed.trace if host == "python" else response["events"]
            native_parent = (
                snapshot(observed) if host == "python" else response["parent"]
            )
            assert answer["result"] == native_result, (
                host,
                fixture,
                answer["result"],
                native_result,
            )
            mismatch = next(
                (
                    i
                    for i, (x, y) in enumerate(
                        zip(answer["events"], native_events, strict=False)
                    )
                    if x != y
                ),
                min(len(answer["events"]), len(native_events)),
            )
            assert answer["events"] == native_events, (
                host,
                fixture,
                mismatch,
                answer["events"][mismatch : mismatch + 3],
                native_events[mismatch : mismatch + 3],
            )
            assert answer["parent"] == native_parent, (host, fixture)
            counts[host][native_result["kind"]] += 1
            children_count[host] += len(native_result["children"])
            precision[host] = max(precision[host], len(native_parent["cache"]))
            retained[host] += warm
            signed[host] += root is not None and native_result["kind"] == "proper"
            long_roots[host] += (
                root is not None
                and len(root) > len(raw)
                and native_result["kind"] == "proper"
            )
            wide_roots[host] += sum(
                native_parent["root"] is not None
                and len(native_parent["root"]) > len(child["modulus"]) - 1
                for child in native_result["children"]
            )
        assert [child["modulus"] for child in actual["children"]] == [
            child["modulus"] for child in response["result"]["children"]
        ]
    assert all(
        all(counts[host][kind] for kind in ("unitRejected", "proper", "whole"))
        and signed[host]
        and long_roots[host]
        and wide_roots[host]
        and precision[host] >= 96
        for host in counts
    ), (counts, signed, long_roots, precision)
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
        resultKinds={host: dict(value) for host, value in counts.items()},
        childConstructors=dict(children_count),
        retainedParentCalls=dict(retained),
        signedProperSplits=dict(signed),
        longOriginalRootInputs=dict(long_roots),
        inheritedRootsWiderThanChildDegree=dict(wide_roots),
        maximumCachePrecision=dict(precision),
        scope="Original proper-norm-factor source prefixes, with independent manual norm/gcd/division/product reports, all exact intermediate calls and parent state, and both actual child normalizations/initializations. Cold/retained parents, unit rejection, whole-norm prefix, proper splits, signed inherited roots wider than children and reducer threshold boundaries are checked. Whole-norm coefficient/sign branch, complete retry trees and full counter asymptotics remain separate.",
    )
    (ROOT / "docs/benchmarks/schoof-proper-split-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
