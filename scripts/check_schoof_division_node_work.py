"""Native division-polynomial arithmetic traces and local Lean work budgets."""

# Preserve literal C# signatures in the isolated offline harness.
# ruff: noqa: E501
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_euclid_work import (
    budgets,
    inverse_budget,
    inverse_cost,
    norm_cost,
    trim_checks,
)
from check_schoof_karatsuba_work import model as convolution_model
from check_schoof_memo_schedule_work import SOURCES as MEMO_SOURCES
from check_schoof_memo_schedule_work import harness as memo_harness
from check_schoof_memo_schedule_work import instrument_python
from check_schoof_newton_cache_work import command
from check_schoof_quotient_work import charge
from check_schoof_quotient_work import model as division_model
from check_schoof_reference_power_work import div_budget

from Python.Set8 import division_polynomials as polys
from Python.Set8.number_theory import inverse

MODULES = (
    "SchoofDivisionBaseExpressions",
    "SchoofDivisionPrimitiveWork",
    "SchoofDivisionBaseWork",
    "SchoofDivisionTaggedWork",
    "SchoofDivisionOddWork",
    "SchoofDivisionFreeWork",
    "SchoofDivisionEvenWork",
    "SchoofDivisionEvenFinishWork",
)
SOURCES = tuple(
    dict.fromkeys(
        (
            "scripts/check_schoof_division_node_work.py",
            "scripts/check_schoof_euclid_work.py",
            "scripts/check_schoof_karatsuba_work.py",
            "scripts/check_schoof_reference_power_work.py",
        )
        + MEMO_SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def normalized(values, p):
    result = [x % p for x in values]
    while result and result[-1] == 0:
        result.pop()
    return tuple(result)


def normalize_budget(ih, h, width):
    return width * ((ih + h + 1) ** 2 + 2) + 2 * width + 4


def multiply_budget(h, width):
    return budgets(h, width)[0] + 2


def difference_budget(h, width):
    return budgets(h, width)[1] + budgets(h, width)[2] + 4


def tag_budget(h, width):
    return 2 * multiply_budget(h, width) + normalize_budget(h, h, 4) + 64


def base_budget(h):
    return (
        max(
            4 * (6 * h + 15) ** 2 + 15 + normalize_budget(3 * h + 7, h, 5),
            11 * (6 * h + 15) ** 2
            + 30
            + normalize_budget(3 * h + 7, h, 7)
            + multiply_budget(h, 7),
        )
        + 6
    )


def raw_base(a, b, h):
    cube = (a * a) * a
    assert a**3 == cube
    three = (-a * a, 12 * b, 6 * a, 0, 3)
    four = (-8 * b * b - cube, -4 * a * b, -5 * a * a, 20 * b, 5 * a, 0, 1)
    prefix_three = (a, b, -1, -a, -a * a, 12, 12 * b, 6, 6 * a, 0, 3)
    prefix_four = (
        a,
        b,
        -8,
        -8 * b,
        -8 * b * b,
        a * a,
        cube,
        -8 * b * b - cube,
        -4,
        -4 * a,
        -4 * a * b,
        -5,
        -5 * a,
        -5 * a * a,
        20,
        20 * b,
        5,
        5 * a,
        0,
        1,
    )
    assert all(abs(v).bit_length() <= 3 * h + 7 for v in prefix_three + prefix_four)
    ops_three = ((-1, a), (-a, a), (12, b), (6, a))
    ops_four = (
        (-8, b),
        (-8 * b, b),
        (a, a),
        (a * a, a),
        (-8 * b * b, cube),
        (-4, a),
        (-4 * a, b),
        (-5, a),
        (-5 * a, a),
        (20, b),
        (5, a),
    )
    c3 = sum(charge(x, y) for x, y in ops_three) + 15
    c4 = sum(charge(x, y) for x, y in ops_four) + 30
    assert c3 <= 4 * (6 * h + 15) ** 2 + 15
    assert c4 <= 11 * (6 * h + 15) ** 2 + 30
    return three, four, c3, c4


CS_TRACE = r"""
internal static class MathTrace {
 internal static int Depth;
 internal static List<object> Events=[];
 internal static Stack<int> Nodes=new();
 internal static List<int> Misses=[];
 internal static int[] TakeMisses(){var r=Misses.ToArray();Misses=[];return r;}
 internal static T Capture<T>(string kind,BigInteger[][] input,Func<T> run) {
  int depth=Depth++;
  try {
   T value=run();
   if(depth==0) {
    BigInteger[][] output=(object?)value switch {
      BigInteger[] array=>[array],
      ValueTuple<BigInteger[],BigInteger[]> pair=>[pair.Item1,pair.Item2],
      BigInteger cell=>[[cell]],
      _=>throw new Exception("Unknown trace value")};
    Events.Add(new{kind,node=Nodes.Count==0?(int?)null:Nodes.Peek(),
      input=input.Select(a=>a.Select(x=>x.ToString()).ToArray()).ToArray(),
      output=output.Select(a=>a.Select(x=>x.ToString()).ToArray()).ToArray()});
   }
   return value;
  } finally {Depth--;}
 }
 internal static object[] Take(){var result=Events.ToArray();Events=[];return result;}
}
internal static class Observe {
 internal static void Read(int n,bool hit,int count){if(!hit){MathTrace.Nodes.Push(n);MathTrace.Misses.Add(n);}}
 internal static void Insert(int n,int count){if(MathTrace.Nodes.Pop()!=n)throw new Exception("Bad stack");}
}
"""
PROGRAM = r"""
using System.Numerics;
using System.Text.Json;
var sessions=JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(args[0]));
List<object> result=[];
foreach(var session in sessions.EnumerateArray()) {
 BigInteger p=BigInteger.Parse(session[0].GetString()!),a=BigInteger.Parse(session[1].GetString()!),b=BigInteger.Parse(session[2].GetString()!);
 DivisionPolynomials plain=new(p,a,b);MathTrace.Take();
 ObservedDivisionPolynomials observed=new(p,a,b);
 var construction=MathTrace.Take();List<object> replies=[];
 foreach(var target in session[3].EnumerateArray()) {
  int n=target.GetInt32();
  foreach(bool free in new[]{false,true}) {
   var expected=free?plain.OddDivisionFree(n):plain.Odd(n);MathTrace.Take();
   var actual=free?observed.OddDivisionFree(n):observed.Odd(n);
   if(!expected.SequenceEqual(actual)||MathTrace.Nodes.Count!=0)throw new Exception("Value/stack mismatch");
   replies.Add(new{result=actual.Select(x=>x.ToString()).ToArray(),events=MathTrace.Take(),misses=MathTrace.TakeMisses()});
  }
 }
 result.Add(new{construction,replies});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(result));
"""


def harness(work):
    project, config, native_hash = memo_harness(work)
    native = work / "Native.cs"
    text = native.read_text(encoding="utf8")
    wrappers = ""
    for name, signature, kind, args, call in (
        (
            "Normalize",
            "internal BigInteger[] Normalize(IEnumerable<BigInteger> source)",
            "N",
            "[values]",
            "RawNormalize(values)",
        ),
        (
            "Mul",
            "internal BigInteger[] Mul(BigInteger[] left, BigInteger[] right)",
            "M",
            "[left,right]",
            "RawMul(left,right)",
        ),
        (
            "Add",
            "internal BigInteger[] Add(BigInteger[] left, BigInteger[] right)",
            "A",
            "[left,right]",
            "RawAdd(left,right)",
        ),
        (
            "Neg",
            "internal BigInteger[] Neg(BigInteger[] value)",
            "G",
            "[value]",
            "RawNeg(value)",
        ),
        (
            "Div",
            "internal (BigInteger[] Quotient, BigInteger[] Remainder) Div(BigInteger[] left, BigInteger[] right)",
            "D",
            "[left,right]",
            "RawDiv(left,right)",
        ),
    ):
        assert text.count(signature) == 1
        text = text.replace(
            signature, signature.replace(f" {name}(", f" Raw{name}("), 1
        )
        before = "var values=source.ToArray();" if name == "Normalize" else ""
        wrappers += (
            signature
            + "{"
            + before
            + f'return MathTrace.Capture("{kind}",{args},()=>{call});'
            + "}\n"
        )
    marker = "    internal BigInteger Prime { get; } = prime;"
    assert text.count(marker) == 1
    text = text.replace(marker, marker + "\n" + wrappers)
    for name, kind in (("Mod", "C"), ("Inverse", "I")):
        signature = (
            f"public static BigInteger {name}(BigInteger value, BigInteger modulus)"
        )
        assert text.count(signature) == 1
        text = text.replace(
            signature, signature.replace(f" {name}(", f" Raw{name}("), 1
        )
        marker = "internal static class NumberTheory{"
        assert text.count(marker) == 1
        text = text.replace(
            marker,
            marker
            + "\n"
            + signature
            + f' => MathTrace.Capture("{kind}",[[value],[modulus]],()=>Raw{name}(value,modulus));\n',
        )
    native.write_text(text + CS_TRACE, encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    return project, config, native_hash


class CacheEvents(list):
    def __init__(self):
        super().__init__()
        self.nodes = []

    def append(self, event):
        if event[0] == "read" and not event[2]:
            self.nodes.append(event[1])
        elif event[0] == "insert":
            assert self.nodes.pop() == event[1]
        super().append(event)


def python_trace(route, n, a, b, p):
    cache_events = CacheEvents()
    function, _ = instrument_python(route, cache_events)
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
            output = [value] if _kind != "D" else value
            if _kind == "I":
                output = [[value]]
            trace.append(
                dict(
                    kind=_kind,
                    node=cache_events.nodes[-1] if cache_events.nodes else None,
                    input=[list(map(str, array)) for array in inputs],
                    output=[list(map(str, array)) for array in output],
                )
            )
            return value

        function.__globals__[name] = capture
    value = function(n, a, b, p)
    assert not cache_events.nodes
    misses = [event[1] for event in cache_events if event[0] == "read" and not event[2]]
    return value, trace, misses


def primitive(event, p, csharp, counts):
    kind = event["kind"]
    inputs = [tuple(map(int, a)) for a in event["input"]]
    output = tuple(tuple(map(int, a)) for a in event["output"])
    counts[kind] += 1
    h = p.bit_length()
    node = event["node"]
    limit = 4 * (node * node + 1) + 12 if node is not None and node >= 5 else 7
    if kind in ("M", "A", "G", "D"):
        assert all(0 <= v < p for a in inputs for v in a)
        assert all(len(a) <= limit for a in inputs)
    if kind == "M":
        raw, work, _, _ = convolution_model(not csharp, *inputs)
        result = normalized(raw, p)
        assert result == polys.multiply_reference(*inputs, p)
        assert all(
            abs(v).bit_length() <= 5 * limit.bit_length() + 2 * h + 4 for v in raw
        )
        cost = work + norm_cost(p, raw) + 2
        assert cost <= multiply_budget(h, limit)
        expected = (result,)
    elif kind == "N":
        (values,) = inputs
        reduced = tuple(v % p for v in values)
        cost = norm_cost(p, values) + trim_checks(reduced) + len(values) + 2
        ih = 3 * h + 7 if node in (3, 4) or len(values) in (5, 7) else h
        assert all(abs(v).bit_length() <= ih for v in values)
        assert cost <= normalize_budget(ih, h, len(values))
        expected = (normalized(values, p),)
    elif kind == "G":
        (values,) = inputs
        reduced = tuple(-v % p for v in values)
        cost = (
            sum(charge(-1, v) + charge(-v, p) + 4 for v in values)
            + trim_checks(reduced)
            + 1
        )
        expected = (normalized(reduced, p),)
    elif kind == "A":
        left, right = inputs
        pairs = [
            (left[i] if i < len(left) else 0, right[i] if i < len(right) else 0)
            for i in range(max(len(left), len(right)))
        ]
        reduced = tuple((x + y) % p for x, y in pairs)
        cost = (
            sum(charge(x, y) + charge(x + y, p) + 5 for x, y in pairs)
            + trim_checks(reduced)
            + 1
        )
        expected = (normalized(reduced, p),)
    elif kind == "D":
        left, right = inputs
        assert len(right) == 4 and right[-1] == 1
        result, stats = division_model(p, right, left, True)
        q, r = (tuple(map(int, a)) for a in result)
        assert (
            (q, r)
            == polys.divide(left, right, p)
            == polys.divide_reference(left, right, p)
        )
        allocated = max(0, len(normalized(left, p)) - 3)
        raw_q = q + (0,) * (allocated - len(q))
        cost = (
            norm_cost(p, left)
            + trim_checks(tuple(v % p for v in left))
            + allocated
            + stats.cost
        )
        cost += (
            norm_cost(p, raw_q)
            + trim_checks(tuple(v % p for v in raw_q))
            + inverse_cost(1, p)
            + 4
        )
        assert cost <= div_budget(h, len(left), 3)
        expected = (q, r)
    elif kind in ("I", "C"):
        (value,), (modulus,) = inputs
        assert modulus == p
        if kind == "I":
            cost = inverse_cost(value, p)
            assert value == 2 and cost <= (2 * h + 1) ** 2 + inverse_budget(h)
            expected = ((inverse(value, p),),)
        else:
            cost = charge(value, p) + 3
            expected = ((value % p,),)
    else:
        raise AssertionError(kind)
    assert output == expected, (kind, node, inputs, output, expected)
    return cost


def check_call(events, misses, route, n, a, b, p, csharp, counts):
    h = p.bit_length()
    a, b = a % p, b % p
    three, four, c3, c4 = raw_base(a, b, h)
    grouped = defaultdict(int)
    globals_ = []
    for event in events:
        work = primitive(event, p, csharp, counts)
        if event["node"] is None:
            globals_.append((event, work))
        else:
            grouped[event["node"]] += work
            if event["kind"] == "N" and event["node"] in (3, 4):
                assert tuple(map(int, event["input"][0])) == (
                    three if event["node"] == 3 else four
                )
    assert len(misses) == len(set(misses))
    assert set(grouped) <= set(misses)
    for index in misses:
        grouped[index] += 0
    total = sum(work for _, work in globals_)
    for node, work in grouped.items():
        if node <= 2:
            assert route == "tagged" and work == 0
            work, bound = 6, base_budget(h)
        elif node in (3, 4):
            assert route == "tagged"
            work += (c3 if node == 3 else c4) + 6
            bound = base_budget(h)
        else:
            assert node >= 5
            width = 4 * (node * node + 1) + 12
            if route == "divisionFree":
                work += 4 + 128
                bound = (
                    (7 if node % 2 else 5) * multiply_budget(h, width)
                    + difference_budget(h, width)
                    + 128
                )
            elif node % 2:
                work += 6 * 64 + 4 + 128
                bound = 6 * tag_budget(h, width) + difference_budget(h, width) + 128
            else:
                work += 5 * 64 + 4 + 2 * 128
                bound = 5 * tag_budget(h, width) + difference_budget(h, width) + 128
                bound += normalize_budget(h, h, 4) + div_budget(h, width, 3)
                bound += (
                    (2 * h + 1) ** 2
                    + inverse_budget(h)
                    + multiply_budget(h, width)
                    + 128
                )
            assert work <= bound, (route, node, work, bound)
        assert work <= bound
        total += work
    if route == "divisionFree":
        assert [e["kind"] for e, _ in globals_] == ["N", "M", "M", "N", "N", "M", "N"]
        assert tuple(map(int, globals_[3][0]["input"][0])) == three
        assert tuple(map(int, globals_[4][0]["input"][0])) == four
        prepared = sum(work for _, work in globals_[:-1]) + c3 + c4 + 27
        bound = (
            normalize_budget(h, h, 4)
            + 2 * multiply_budget(h, 7)
            + 2 * base_budget(h)
            + 15
        )
        assert prepared <= bound
    else:
        assert [e["kind"] for e, _ in globals_] == ([] if csharp else ["N", "I"])
    return total, len(grouped)


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    work = ROOT / "outputs/research/schoof-division-node-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = harness(work)
    targets = [31, 1, 17, 31, 9, 23, 5, 3, 7, 11, 23]
    sessions = [
        [str(p), str(a), str(b), targets]
        for p in (5, 17, 257, 2**127 - 1)
        for a, b in ((0, 0), (1, -2), (-(2**130) - 7, 2**132 + 3))
    ]
    matrix, replies = work / "cases.json", work / "replies.json"
    matrix.write_text(json.dumps(sessions), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/MemoScheduleWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    python_counts, csharp_counts = Counter(), Counter()
    python_work = csharp_work = node_checks = calls = 0
    for session, native_session in zip(sessions, native, strict=True):
        p, a, b = map(int, session[:3])
        construction = native_session["construction"]
        assert [e["kind"] for e in construction] == ["C", "C"]
        construction_cost = sum(
            primitive(e, p, True, csharp_counts) for e in construction
        )
        ih = max(abs(a).bit_length(), abs(b).bit_length())
        assert construction_cost <= 2 * (ih + p.bit_length() + 1) ** 2 + 6
        csharp_work += construction_cost
        reply_iter = iter(native_session["replies"])
        for n in targets:
            for route in ("tagged", "divisionFree"):
                value, events, misses = python_trace(route, n, a, b, p)
                reply = next(reply_iter)
                assert value == tuple(map(int, reply["result"]))
                assert value == polys.division_polynomial_division_free(n, a, b, p)
                py_cost, py_nodes = check_call(
                    events, misses, route, n, a, b, p, False, python_counts
                )
                cs_cost, cs_nodes = check_call(
                    reply["events"],
                    reply["misses"],
                    route,
                    n,
                    a,
                    b,
                    p,
                    True,
                    csharp_counts,
                )
                python_work += py_cost
                csharp_work += cs_cost
                node_checks += py_nodes + cs_nodes
                calls += 1
        assert next(reply_iter, None) is None
    assert all(
        sha256((ROOT / n).read_bytes()).hexdigest() == h for n, h in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        nativeCalls=calls,
        pythonCalls=calls,
        nativeRetainedSessions=len(sessions),
        localNodeChecks=node_checks,
        pythonPrimitiveCounts=dict(python_counts),
        csharpPrimitiveCounts=dict(csharp_counts),
        pythonProjectedPrimitiveAndLocalWork=str(python_work),
        csharpProjectedPrimitiveAndLocalWork=str(csharp_work),
        signedInputBits=max(
            max(abs(int(s[1])).bit_length(), abs(int(s[2])).bit_length())
            for s in sessions
        ),
        maximumFieldBits=127,
        maximumRoot=31,
        allOrdinaryProductInputsAndRawOutputsBounded=True,
        eagerFreePreparationCharged=True,
        csharpRepeatedCubicReadsObserved=True,
        computedLeadingInverseAndTwoInverses=True,
        integerCubeManualRouteAgrees=True,
        sourceBodiesAndManualArithmeticAgree=True,
        completeMemoEntryAndSessionArithmeticCost=False,
        nativeSourceSha256=native_hash,
        sourceSha256=pins,
        scope="Local division-polynomial arithmetic only: base expression prefixes, eager free setup, every normalized product/difference, manual cubic division, leading inverse, inverse of two and actual retained-source behavior. Final public guards, total memo-node arithmetic composition and full counter/prime-search costs remain separate.",
    )
    destination = ROOT / "docs/benchmarks/schoof-division-node-work-checks.json"
    destination.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(json.dumps({k: v for k, v in receipt.items() if k != "sourceSha256"}))


if __name__ == "__main__":
    entrypoint(main)
