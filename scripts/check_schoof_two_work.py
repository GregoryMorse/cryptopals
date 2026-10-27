"""Literal two-torsion arithmetic and post-primality curve-guard checks.

Both native branches and full power/gcd traces are compared with the
existing manual arithmetic reports. Curve parity has an independent direct
finite-field enumeration check. No protocol or recovery experiment runs.
"""

# Native source fragments retain their original formatting.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import textwrap
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from types import FunctionType

import check_schoof_euclid_work as euclid
import check_schoof_reference_power_work as reference
from _common import ROOT, entrypoint
from check_schoof_integer_work import method
from check_schoof_quotient_work import charge, source_slice

from Python.Set8 import schoof
from Python.Set8.division_polynomials import gcd, power_mod

MODULES = (
    "SchoofGcdDegreeBridge",
    "SchoofTwoCubicWork",
    "SchoofTwoResidueWork",
    "SchoofCurveGuardWork",
    "SchoofCheckedTwoWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_two_work.py", "scripts/check_schoof_integer_work.py")
        + reference.SOURCES
        + euclid.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def discriminant(a, b):
    return 4 * ((a * a) * a) + 27 * (b * b)


def guard_model(p, a, b):
    ih, h = max(abs(a).bit_length(), abs(b).bit_length()), p.bit_length()
    work = charge(p, 5) + 3
    if p < 5:
        assert work <= (h + 4) ** 2 + 3
        return False, work
    raw = discriminant(a, b)
    reached = [a, b, 0, 4, 5, 27, a * a, a**3, 4 * a**3, b * b, 27 * b * b, raw]
    assert max(abs(v).bit_length() for v in reached) <= 3 * ih + 6
    ops = [(a, a), (a * a, a), (4, a**3), (b, b), (27, b * b), (4 * a**3, 27 * b * b)]
    arithmetic = sum(charge(x, y) for x, y in ops) + 16
    arithmetic += charge(raw, p) + charge(p, p) + charge(raw % p, 0) + 8
    limit = 9 * (2 * (3 * ih + h + 6) + 1) ** 2 + 24
    assert arithmetic <= limit
    return raw % p != 0, work + arithmetic


def setup_work(p, a, b, csharp):
    raw = (b, a, 0, 1)
    if csharp:
        return (
            euclid.norm_cost(p, raw)
            + euclid.trim_checks(tuple(x % p for x in raw))
            + len(raw)
            + 2
            + 8
        )
    return charge(b, p) + charge(a, p) + 8


def allowance(p, a, b):
    ih, h = max(abs(a).bit_length(), abs(b).bit_length()), p.bit_length()
    normalize = 4 * ((ih + 1 + h + 1) ** 2 + 2) + 2 * 4 + 4
    setup = normalize + 2 * (ih + h + 1) ** 2 + 8
    power = (
        h * (2 * reference.unit_budget(h, 3, 3) + reference.bit_budget(h))
        + (h + 1) ** 2
        + 3
    )
    _, neg, added, _, _ = euclid.budgets(h, 3)
    difference = neg + added + 4
    mul, _, _, div, _ = euclid.budgets(h, 5)
    common_gcd = 3 * (div + 2) + euclid.inverse_budget(h) + mul + 8
    return setup + power + difference + common_gcd + 41


def branch_model(p, a, b, csharp):
    cubic = (b % p, a % p, 0, 1)
    xp, power_events, power_work, rounds, calls = reference.model(
        p, cubic, (0, 1), p, csharp
    )
    subtraction = euclid.Recorder(p, cubic, xp, True, True, not csharp)
    fixed = subtraction.add(xp, subtraction.neg((0, 1)))
    difference_work = subtraction.cost + 3
    recorder = euclid.Recorder(p, cubic, fixed, True, True, not csharp)
    result = euclid.reference(recorder, cubic, fixed)
    recorder.done(True)
    assert len(xp) <= 3 and len(fixed) <= 3 and len(result) <= 4
    assert all(0 <= x < p for values in (cubic, xp, fixed, result) for x in values)
    work = (
        setup_work(p, a, b, csharp)
        + power_work
        + difference_work
        + recorder.cost
        + charge(len(result), 1)
        + 16
    )
    assert work <= allowance(p, a, b)
    return dict(
        cubic=cubic,
        power=xp,
        fixed=fixed,
        gcd=result,
        value=0 if len(result) > 1 else 1,
        powerEvents=power_events,
        gcdEvents=recorder.events,
        work=work,
        rounds=rounds,
        calls=calls,
    )


def python_guard():
    tree = ast.parse(
        textwrap.dedent(inspect.getsource(schoof._count_points_with_residues))
    )
    found = [
        n.test
        for n in ast.walk(tree)
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.Compare)
        and any(isinstance(op, ast.Pow) for op in ast.walk(n.test))
    ]
    assert len(found) == 1
    code = (
        "def guard(a,b,field):\n    return field >= 5 and not ("
        + ast.unparse(found[0])
        + ")\n"
    )
    namespace = {}
    exec(compile(code, "<literal scalar curve guard>", "exec"), namespace)
    return namespace["guard"]


def python_branch(p, a, b):
    frame = {}
    namespace = dict(schoof._trace_mod_prime.__globals__)
    gcd_fn, gcd_ns = euclid.instrument(gcd, True)

    def power(left, exponent, modulus, field):
        result = power_mod(left, exponent, modulus, field)
        frame.update(cubic=tuple(modulus), power=result)
        return result

    def common(left, right, field):
        frame["fixed"] = tuple(right)
        recorder = euclid.Recorder(field, tuple(left), tuple(right), True, True, True)
        gcd_ns.update(
            _tracker=recorder,
            divide=recorder.div,
            multiply=recorder.mul,
            inverse=recorder.inverse,
        )
        result = gcd_fn(left, right, field)
        recorder.done(True)
        assert result == gcd(left, right, field)
        frame.update(gcd=result, gcdEvents=recorder.events)
        return result

    namespace.update(power_mod=power, gcd=common)
    native = FunctionType(schoof._trace_mod_prime.__code__, namespace)
    frame["value"] = native(a, b, p, 2)
    return frame


def point_parity(p, a, b):
    squares = Counter(y * y % p for y in range(p))
    count = 1 + sum(squares[(x * x * x + a * x + b) % p] for x in range(p))
    return (p + 1 - count) % 2


def write_harness(work):
    project, config, _ = reference.harness(work)
    native_path = work / "Native.cs"
    native = native_path.read_text(encoding="utf8")
    field = method(native, "internal sealed class PolynomialField(BigInteger prime)")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    gcd_source = source_slice(
        source,
        "    internal BigInteger[] Gcd(",
        "    internal BigInteger[] InverseMod(",
    )
    observed = gcd_source.replace(" Gcd(", " GcdObservedGcd(", 1)
    for old, new in [
        ("Div(", "GcdObservedDiv("),
        ("Mul(", "GcdObservedMul("),
        ("NumberTheory.Inverse(", "GcdObservedInverse("),
    ]:
        observed = observed.replace(old, new)
    loop = "        while (right.Length > 0) (left, right) = (right, GcdObservedDiv(left, right).Remainder);"
    assert observed.count(loop) == 1
    observed = observed.replace(
        loop,
        "        while(right.Length>0){GcdObserveState(left,right);(left,right)=(right,GcdObservedDiv(left,right).Remainder);}\n        GcdObserveState(left,right);",
    )
    wrappers = euclid.CS_WRAPPERS
    for name in [
        "ObserveState",
        "ObservedMul",
        "ObservedNeg",
        "ObservedAdd",
        "ObservedDiv",
        "ObservedInverse",
        "ObservedNotEqual",
    ]:
        wrappers = wrappers.replace(name, "Gcd" + name)
    native = (
        native.replace(field, field[:-1] + observed + wrappers + "}", 1)
        + euclid.CS_TRACE
    )
    begin = source.index(
        "        if (ell == 2)", source.index("    private static int TraceModPrime(")
    )
    branch = method(source[begin:], "        if (ell == 2)")
    branch = branch[branch.index("{") + 1 : branch.rfind("}")]
    assert branch.count("polys.Gcd(") == 1 and branch.count("BigInteger[] xp =") == 1
    branch = branch.replace("polys.Gcd(", "Common(polys,")
    marker = "            BigInteger[] xp = polys.PowerMod([0, 1], field, cubic);"
    assert branch.count(marker) == 1
    branch = branch.replace(
        marker,
        marker
        + '\n            Cubic=cubic;Power=xp;Observe.Events=[];var observed=polys.ObservedPower([0,1],field,cubic);if(!xp.SequenceEqual(observed))throw new Exception("Changed Frobenius power");PowerEvents=Observe.Events;',
    )
    guard = next(
        line.strip()[4:-1]
        for line in source.splitlines()
        if line.strip().startswith("if (NumberTheory.Mod(4 * BigInteger.Pow(a, 3)")
    )
    native += """
internal static class Two {
 internal static BigInteger[] Cubic=[],Power=[],Fixed=[],Gcd=[];
 internal static object PowerEvents=new object(),GcdEvents=new object();
 private static BigInteger[] Common(PolynomialField polys,BigInteger[] left,BigInteger[] right){
   Fixed=right;Gcd=polys.Gcd(left,right);Trace.Current=new();var observed=polys.GcdObservedGcd(left,right);
   if(!Gcd.SequenceEqual(observed))throw new Exception("Changed native gcd");GcdEvents=Trace.Current.Events;return Gcd;
 }
 internal static bool Accepts(BigInteger a,BigInteger b,BigInteger field)=>field>=5 && !(GUARD);
 internal static int Run(BigInteger a,BigInteger b,BigInteger field){BRANCH}
}
""".replace("GUARD", guard).replace("BRANCH", branch)
    native_path.write_text(native, encoding="utf8", newline="\n")
    program = """using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> replies=[];
foreach(var row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[1].GetString()!),b=BigInteger.Parse(row[2].GetString()!);
 bool accepted=Two.Accepts(a,b,p);int value=-1;
 if(accepted)value=Two.Run(a,b,p);
 replies.Add(new{accepted,value,cubic=accepted?Two.Cubic.Select(x=>x.ToString()).ToArray():[],
   power=accepted?Two.Power.Select(x=>x.ToString()).ToArray():[],fixedValues=accepted?Two.Fixed.Select(x=>x.ToString()).ToArray():[],
   gcd=accepted?Two.Gcd.Select(x=>x.ToString()).ToArray():[],powerEvents=accepted?Two.PowerEvents:Array.Empty<object>(),gcdEvents=accepted?Two.GcdEvents:Array.Empty<object>()});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
"""
    (work / "Program.cs").write_text(program, encoding="utf8", newline="\n")
    return project, config


def cases():
    for p in (5, 7, 11, 13, 17, 19, 23, 31, 37, 101):
        for a in range(-3, 4):
            for b in range(-3, 4):
                yield p, a, b
        for bits in (1, 16, 64, 127, 256):
            yield p, -((1 << bits) + 1), (1 << bits) - 1
    for p in range(5):
        for a, b in ((0, 0), (-1, 0), (2, -3)):
            yield p, a, b


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-two-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config = write_harness(work)
    guard = python_guard()
    matrix, expected = [], []
    totals = Counter()
    for p, a, b in cases():
        matrix.append(list(map(str, (p, a, b))))
        accepted, guard_work = guard_model(p, a, b)
        assert guard(a, b, p) == accepted
        ih, h = max(abs(a).bit_length(), abs(b).bit_length()), p.bit_length()
        guard_budget = (h + 4) ** 2 + 3 + 9 * (2 * (3 * ih + h + 6) + 1) ** 2 + 24
        assert guard_work <= guard_budget
        row = dict(
            accepted=accepted,
            value=-1,
            cubic=[],
            power=[],
            fixedValues=[],
            gcd=[],
            powerEvents=[],
            gcdEvents=[],
        )
        totals["calls"] += 1
        if not accepted:
            totals["smallFieldRejections" if p < 5 else "singularRejections"] += 1
            assert guard_work + 1 <= guard_budget + allowance(p, a, b) + 1
            expected.append(row)
            continue
        python = branch_model(p, a, b, False)
        csharp = branch_model(p, a, b, True)
        actual = python_branch(p, a, b)
        for key in ("cubic", "power", "fixed", "gcd", "value"):
            assert actual[key] == python[key] == csharp[key], key
        assert actual["gcdEvents"] == python["gcdEvents"]
        assert python["value"] == point_parity(p, a, b)
        for host, result in [("python", python), ("csharp", csharp)]:
            assert (
                guard_work + result["work"] + 1 <= guard_budget + allowance(p, a, b) + 1
            )
            totals[host + "Work"] += guard_work + result["work"] + 1
        totals["accepted"] += 1
        totals["zeroDifferences"] += not python["fixed"]
        totals["constantGcds"] += len(python["gcd"]) == 1
        totals["nonconstantGcds"] += len(python["gcd"]) > 1
        totals["powerRounds"] += python["rounds"]
        totals["powerProducts"] += python["calls"]
        row.update(
            value=csharp["value"],
            cubic=list(map(str, csharp["cubic"])),
            power=list(map(str, csharp["power"])),
            fixedValues=list(map(str, csharp["fixed"])),
            gcd=list(map(str, csharp["gcd"])),
            powerEvents=csharp["powerEvents"],
            gcdEvents=csharp["gcdEvents"],
        )
        expected.append(row)
    cases_path = work / "cases.json"
    replies_path = work / "replies.json"
    cases_path.write_text(json.dumps(matrix, separators=(",", ":")), encoding="utf8")
    reference.command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    reference.command(
        "dotnet",
        "build",
        project,
        "--configuration",
        "Release",
        "--no-restore",
        "--verbosity",
        "quiet",
    )
    reference.command(
        "dotnet",
        work / "bin/Release/net10.0/ReferencePowerWork.dll",
        cases_path,
        replies_path,
    )
    replies = json.loads(replies_path.read_text(encoding="utf8"))
    assert len(replies) == len(expected)
    for index, (actual, wanted) in enumerate(zip(replies, expected, strict=True)):
        assert actual == wanted, (
            index,
            matrix[index],
            [
                (k, actual.get(k), wanted[k])
                for k in wanted
                if actual.get(k) != wanted[k]
            ],
        )
    assert (
        totals["zeroDifferences"] > 0
        and totals["smallFieldRejections"] == 15
        and totals["singularRejections"] > 0
    )
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES
    }
    result = dict(
        passed=True,
        pureMathematicsOnly=True,
        fullCounterCost=False,
        postPrimalityGuardOnly=True,
        callsPerLanguage=len(matrix),
        coverage=dict(totals),
        sourceSha256=pins,
        maximumCoefficientBits=257,
        independentParityEnumeration=True,
        fullPowerAndGcdTracesChecked=True,
        zeroDifferenceCovered=True,
        bothGcdOrdersNotSubstituted=True,
        matrixSha256=sha256(cases_path.read_bytes()).hexdigest(),
        nativeRepliesSha256=sha256(replies_path.read_bytes()).hexdigest(),
        nativeSourceSha256=sha256(
            (work / "Native.cs").read_bytes() + (work / "Program.cs").read_bytes()
        ).hexdigest(),
    )
    receipt = ROOT / "docs/benchmarks/schoof-two-work-checks.json"
    previous = (
        json.loads(receipt.read_text(encoding="utf8")) if receipt.exists() else {}
    )
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != result:
        result["recordedAtUtc"] = datetime.now(UTC).isoformat()
        temporary = receipt.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf8", newline="\n"
        )
        temporary.replace(receipt)
    print(
        f"PASS: {len(matrix)} two-torsion/guard cases per host; {totals['accepted']} exact parities; {totals['zeroDifferences']} zero differences; all work bounds hold"
    )


if __name__ == "__main__":
    entrypoint(main)
