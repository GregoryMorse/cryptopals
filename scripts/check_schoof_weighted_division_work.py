"""Whole division-polynomial reports: native values, cache states and Lean budgets."""

# Preserve literal C# signatures in the isolated source-only harness.
# ruff: noqa: E501
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_schoof_division_node_work as local
from _common import ROOT, entrypoint
from check_schoof_euclid_work import inverse_budget
from check_schoof_memo_schedule_work import (
    dependencies,
    instrument_python,
    reference_schedule,
)
from check_schoof_newton_cache_work import command
from check_schoof_quotient_work import charge
from check_schoof_reference_power_work import div_budget

from Python.Set8 import division_polynomials as polys
from Python.Set8.number_theory import inverse

MODULES = (
    "SchoofMemoCacheQuery",
    "SchoofWeightedMemo",
    "SchoofWeightedMemoArithmetic",
    "SchoofWeightedMemoCache",
    "SchoofWeightedMemoBounds",
    "SchoofDivisionIndexWork",
    "SchoofDivisionMemoAssemblyWork",
    "SchoofDivisionPublicGuard",
    "SchoofDivisionWeightedMemo",
    "SchoofDivisionWeightedProjection",
    "SchoofDivisionWeightedEntryCore",
    "SchoofDivisionWeightedPublicTagged",
    "SchoofDivisionWeightedPublicFree",
    "SchoofWeightedReportSequence",
    "SchoofDivisionWeightedSession",
    "SchoofDivisionWeightedPublicSession",
    "SchoofDivisionWeightedAgreement",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_weighted_division_work.py",)
        + local.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def guard_cost(p, n):
    value = charge(n, 1) + 3
    if n < 1:
        return value
    value += charge(n, 2) + charge(n % 2, 0) + 3
    return value if n % 2 == 0 else value + charge(p, 3) + 3


def guard_budget(h, k):
    return (k + 2) ** 2 + (k + 3) ** 2 + (h + 3) ** 2 + 13


def index_cost(route, n):
    kids = dependencies(route, n)
    return (
        7 * charge(n, 4)
        + 3 * charge(n, 2)
        + sum(charge(n // 2, child - n // 2) for child in kids)
        + (len(kids) + 12) * (n.bit_length() + 8)
        + 64
    )


def index_budget(k):
    return 7 * (k + 4) ** 2 + 10 * (k + 3) ** 2 + 19 * (k + 8) + 64


def unit_budget(route, h, k, n):
    width = 4 * (max(n, 4) ** 2 + 1) + 12
    mul = local.multiply_budget(h, width)
    diff = local.difference_budget(h, width)
    if route == "tagged":
        tag = local.tag_budget(h, width)
        odd = 6 * tag + diff + 128
        even = (
            5 * tag
            + diff
            + 128
            + local.normalize_budget(h, h, 4)
            + div_budget(h, width, 3)
            + (2 * h + 1) ** 2
            + inverse_budget(h)
            + mul
            + 128
        )
    else:
        odd, even = 7 * mul + diff + 128, 5 * mul + diff + 128
    return index_budget(k) + max(local.base_budget(h), odd, even) + 2


def memo_budget(double_hit, initial, n, k, unit):
    weight = n.bit_length() + 1
    return (
        9 * weight * unit
        + (63 * weight + 1)
        * (2 if double_hit else 1)
        * ((initial + 9 * weight) * ((2 * k + 1) ** 2 + 2) + 1)
        + 9 * weight * (k + 2)
    )


def session_budget(initial, indices, k, unit):
    weight = sum(n.bit_length() + 1 for n in indices)
    return (
        9 * weight * unit
        + (63 * weight + len(indices))
        * ((initial + 9 * weight) * ((2 * k + 1) ** 2 + 2) + 1)
        + 9 * weight * (k + 2)
    )


def cache_work(route, n, initial, events, double_hit):
    expected, final = reference_schedule(route, n, set(initial))
    assert events == expected
    keys = list(initial)
    total = reads = misses = 0
    for event in events:
        if event[0] == "read":
            _, index, hit, count = event
            assert count == len(keys) and len(keys) == len(set(keys))
            cost = 1
            for key in keys:
                cost += charge(index, key) + 2
                if key == index:
                    break
            assert hit == (index in keys)
            total += cost * (2 if hit and double_hit else 1)
            reads += 1
            misses += not hit
        else:
            _, index, count = event
            assert index not in keys
            keys.insert(0, index)
            assert count == len(keys)
            total += index.bit_length() + 2
    assert set(keys) == final
    assert misses == len(keys) - len(initial)
    assert reads <= 7 * misses + 1
    return total, keys, reads, misses


def python_trace(route, n, a, b, p):
    events = local.CacheEvents()
    function, holders = instrument_python(route, events)
    trace = []
    for name, kind, body in (
        ("normalize", "N", polys.normalize),
        ("multiply", "M", polys.multiply),
        ("add", "A", polys.add),
        ("negate", "G", polys.negate),
        ("divide", "D", polys.divide),
        ("inverse", "I", inverse),
    ):

        def capture(*args, _kind=kind, _body=body):
            value = _body(*args)
            inputs = [[args[0]], [args[1]]] if _kind == "I" else args[:-1]
            output = value if _kind == "D" else [[value]] if _kind == "I" else [value]
            trace.append(
                dict(
                    kind=_kind,
                    node=events.nodes[-1] if events.nodes else None,
                    input=[list(map(str, array)) for array in inputs],
                    output=[list(map(str, array)) for array in output],
                )
            )
            return value

        function.__globals__[name] = capture
    try:
        result = function(n, a, b, p)
    except ValueError:
        assert n < 1 or n % 2 == 0 or p <= 3
        assert not trace and not events and not holders
        return None, trace, [], events
    assert not events.nodes and len(holders) == 1
    misses = [e[1] for e in events if e[0] == "read" and not e[2]]
    return result, trace, misses, events


def harness(work):
    project, config, native_hash = local.harness(work)
    path = work / "Native.cs"
    source = path.read_text(encoding="utf8")
    source = source.replace(
        "internal static void Read(int n,bool hit,int count){",
        'internal static void Read(int n,bool hit,int count){CacheLog.Events.Add(new object[]{"read",n,hit,count});',
    ).replace(
        "internal static void Insert(int n,int count){",
        'internal static void Insert(int n,int count){CacheLog.Events.Add(new object[]{"insert",n,count});',
    )
    source += """
internal static class CacheLog {
 internal static List<object[]> Events=[];
 internal static object[][] Take(){var result=Events.ToArray();Events=[];return result;}
}
"""
    path.write_text(source, encoding="utf8")
    program = (
        local.PROGRAM.replace(
            "var expected=free?plain.OddDivisionFree(n):plain.Odd(n);MathTrace.Take();",
            "BigInteger[]? expected=null;try{expected=free?plain.OddDivisionFree(n):plain.Odd(n);}catch(ArgumentException){}MathTrace.Take();",
        )
        .replace(
            "var actual=free?observed.OddDivisionFree(n):observed.Odd(n);",
            "BigInteger[]? actual=null;try{actual=free?observed.OddDivisionFree(n):observed.Odd(n);}catch(ArgumentException){}",
        )
        .replace(
            "!expected.SequenceEqual(actual)",
            "!(expected is null?actual is null:actual is not null&&expected.SequenceEqual(actual))",
        )
        .replace("result=actual.Select", "result=actual?.Select")
        .replace(
            "misses=MathTrace.TakeMisses()",
            "misses=MathTrace.TakeMisses(),cacheEvents=CacheLog.Take()",
        )
    )
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, native_hash


def call_work(route, n, a, b, p, csharp, events, misses, cache_events, initial, counts):
    local_work, nodes = local.check_call(
        events, misses, route, n, a, b, p, csharp, counts
    )
    h, k = p.bit_length(), max(n, 4).bit_length()
    control = sum(index_cost(route, node) + 2 for node in misses)
    assert all(index_cost(route, node) <= index_budget(k) for node in misses)
    if route == "divisionFree":
        _, _, c3, c4 = local.raw_base(a % p, b % p, h)
        local_work += c3 + c4 + 27  # All eager raw bases and seed/setup administration.
    if not csharp:
        local_work += charge(a, p) + charge(b, p) + 6
    if route == "tagged":
        local_work += 64  # Public parity/array projection.
    cache, keys, reads, count = cache_work(
        route, n, initial, cache_events, route == "divisionFree" and not csharp
    )
    actual = local_work + control + cache + guard_cost(p, n)
    unit = unit_budget(route, h, k, n)
    bound = memo_budget(
        route == "divisionFree" and not csharp, len(initial), n, k, unit
    )
    if route == "divisionFree":
        bound += (
            local.normalize_budget(h, h, max(n, 4) ** 2 + 1)
            + local.normalize_budget(h, h, 4)
            + 2 * local.multiply_budget(h, 7)
            + 2 * local.base_budget(h)
            + 15
        )
    else:
        bound += 64
        if not csharp:
            bound += (
                local.normalize_budget(h, h, 4) + (2 * h + 1) ** 2 + inverse_budget(h)
            )
    if not csharp:
        ih = max(abs(a).bit_length(), abs(b).bit_length())
        bound += 2 * (ih + h + 1) ** 2 + 6
    bound += guard_budget(h, abs(n).bit_length())
    assert actual <= bound
    return actual, keys, reads, count, nodes


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-weighted-division-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, source_hash = harness(work)
    targets = [31, -3, 0, 1, 2, 17, 31, 9, 23, 5, 3, 7, 11, 23]
    sessions = [
        [str(p), str(a), str(b), targets]
        for p in (5, 17, 257, 2**127 - 1)
        for a, b in ((0, 0), (1, -2), (-(2**130) - 7, 2**132 + 3))
    ]
    sessions += [[str(p), "-7", "11", [-3, 0, 1, 2, 3, 5]] for p in (2, 3)]
    matrix, replies = work / "cases.json", work / "replies.json"
    matrix.write_text(json.dumps(sessions), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/MemoScheduleWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    py_counts, cs_counts = Counter(), Counter()
    calls = rejected = nodes = total_reads = total_misses = 0
    py_work = cs_work = 0
    for session, response in zip(sessions, native, strict=True):
        p, a, b = map(int, session[:3])
        cs_work += sum(
            local.primitive(e, p, True, cs_counts) for e in response["construction"]
        )
        assert [e["kind"] for e in response["construction"]] == ["C", "C"]
        retained, tagged_total, selected = [], 0, []
        for n, tag, free in zip(
            session[3], response["replies"][::2], response["replies"][1::2], strict=True
        ):
            for route, reply in (("tagged", tag), ("divisionFree", free)):
                value, events, misses, reads = python_trace(route, n, a, b, p)
                assert value == (
                    None
                    if reply["result"] is None
                    else tuple(map(int, reply["result"]))
                )
                calls += 1
                if value is None:
                    assert (
                        not reply["events"]
                        and not reply["misses"]
                        and not reply["cacheEvents"]
                    )
                    assert guard_cost(p, n) <= guard_budget(
                        p.bit_length(), abs(n).bit_length()
                    )
                    py_work += guard_cost(p, n)
                    cs_work += guard_cost(p, n)
                    rejected += 1
                    continue
                assert value == polys.division_polynomial(n, a, b, p)
                assert value == polys.division_polynomial_division_free(n, a, b, p)
                py_initial = [] if route == "tagged" else list(range(5))
                py = call_work(
                    route,
                    n,
                    a,
                    b,
                    p,
                    False,
                    events,
                    misses,
                    reads,
                    py_initial,
                    py_counts,
                )
                cs = call_work(
                    route,
                    n,
                    a,
                    b,
                    p,
                    True,
                    reply["events"],
                    reply["misses"],
                    reply["cacheEvents"],
                    retained if route == "tagged" else list(range(5)),
                    cs_counts,
                )
                py_work += py[0]
                cs_work += cs[0]
                nodes += py[4] + cs[4]
                total_reads += py[2] + cs[2]
                total_misses += py[3] + cs[3]
                if route == "tagged":
                    retained, tagged_total = cs[1], tagged_total + cs[0]
                    selected.append(n)
        if selected:
            h, limit = p.bit_length(), max(selected)
            k = max(limit, 4).bit_length()
            bound = session_budget(0, selected, k, unit_budget("tagged", h, k, limit))
            bound += sum(64 + guard_budget(h, n.bit_length()) for n in selected)
            assert tagged_total <= bound
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        pythonCalls=calls,
        nativeCalls=calls,
        rejectionChecksPerLanguage=rejected,
        retainedSessions=12,
        smallFieldRejectionSessions=2,
        localNodeChecks=nodes,
        cacheReads=total_reads,
        cacheMisses=total_misses,
        pythonProjectedWork=str(py_work),
        csharpProjectedWork=str(cs_work),
        pythonPrimitiveCounts=dict(py_counts),
        csharpPrimitiveCounts=dict(cs_counts),
        completeMemoEntryAndSessionArithmeticCost=True,
        fullSchoofCost=False,
        fullSEACost=False,
        nativeSourceSha256=source_hash,
        sourceSha256=pins,
        scope="Whole projected deterministic division-polynomial arithmetic and manual-cache-reference work. Native cache events and arrays agree with the proved evaluator on prime fields, including characteristic-divisible indices, repeated calls, eager free setup, input reductions, short-circuit rejection and final projection/normalization. Native parent arithmetic may interleave with child evaluation; primitive events are grouped by their active miss node. All generated prime-field children succeed, so this preserves values and additive work. Control charges are conservative envelopes, not exact machine instruction counts. No compiler/ABI, hash-table implementation, allocator, wall-time, full-counter or prime-selection claim.",
    )
    destination = ROOT / "docs/benchmarks/schoof-weighted-division-work-checks.json"
    destination.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({k: v for k, v in receipt.items() if k != "sourceSha256"}))


if __name__ == "__main__":
    entrypoint(main)
