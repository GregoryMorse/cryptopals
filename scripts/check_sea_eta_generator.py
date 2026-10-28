"""Replay the complete manual eta entry, guards and normalized relation.

Observers preserve literal arithmetic. Existing component receipts cover
all core arithmetic; this matrix composes original-parameter prices and
checks real public results, first failures, skipped work and final copies.
"""

# Literal C# observation fragments preserve source formatting.
# ruff: noqa: E501

from __future__ import annotations

import ast
import copy
import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from math import isqrt

import check_sea_eta_newton_composition as core
import check_sea_series_division as division
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge
from check_schoof_newton_cache_work import command

from Python.Set8 import eta_modular, schoof_primes

MODULES = (
    "SEAEtaLevelTrial",
    "SEAEtaLevelWork",
    "SEAEtaLevelGuard",
    "SEAEtaTrim",
    "SEAEtaTrimWork",
    "SEAEtaNormalizeWork",
    "SEAEtaEntryChecks",
    "SEAEtaEntryData",
    "SEAEtaEntryDomains",
    "SEAEtaNormalizedBounds",
    "SEAEtaNormalizedCore",
    "SEAEtaGeneratorWork",
    "SEAEtaGeneratorResults",
)
SOURCES = tuple(
    dict.fromkeys(
        (
            "scripts/check_sea_eta_generator.py",
            "Python/Set8/schoof_primes.py",
            "docs/benchmarks/sea-eta-newton-composition-checks.json",
        )
        + core.SOURCES
        + division.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def fresh_observation():
    return dict(
        phase="level",
        levelChecks=0,
        levelTests=0,
        levelIncrements=0,
        factor=None,
        denominators=[],
        etaCalls=0,
        jCalls=0,
        multiplyCalls=0,
        extractorCalls=0,
        rawRows=None,
        trimChecks=0,
        pops=0,
        copied=0,
        reverseRows=0,
    )


def level_model(n, csharp):
    obs = fresh_observation()
    price = charge(n, 3) + 3
    if n < 3:
        return False, obs, price
    if csharp:
        price += charge(n, 1) + 4
        if n & 1 == 0:
            obs["factor"] = 2
            return False, obs, price
    else:
        price += charge(n, 2) + 3
    d = 2
    while True:
        obs["levelChecks"] += 1
        price += charge(n, d) + 3 if csharp else charge(d, d) + charge(d * d, n) + 3
        if d * d > n:
            break
        obs["levelTests"] += 1
        price += charge(n, d) + 3
        if n % d == 0:
            obs["factor"] = d
            if csharp:
                price += charge(d, 1) + 3
                obs["levelIncrements"] += 1
            break
        price += charge(d, 1) + 3
        obs["levelIncrements"] += 1
        d += 1
    price += 3
    accepted = obs["factor"] is None
    assert accepted == all(n % d for d in range(2, isqrt(n) + 1))
    assert obs["levelTests"] <= isqrt(n) - 1
    assert obs["levelIncrements"] == obs["levelTests"] - int(
        not csharp and not accepted
    )
    return accepted, obs, price


def level_budget(n):
    natural = max(n, 0)
    step = 5 * (4 * (natural.bit_length() + 2) + 1) ** 2 + 20
    return (
        charge(n, 3)
        + 3
        + charge(n, 1)
        + 4
        + charge(natural, 2)
        + 3
        + (isqrt(natural) + 1) * step
        + 3
    )


def guard_model(request, csharp):
    n, ver, route = request["ell"], request["verification"], request["route"]
    m = None if request["modulus"] is None else int(request["modulus"])
    accepted, observed, level_price = level_model(n, csharp)
    checks = dict(
        level=(accepted, level_price),
        modulus=(m is None or m >= 2, 1 if m is None else charge(m, 2) + 3),
        verification=(ver >= 0, charge(ver, 0) + 3),
        route=(route in ("series", "polynomial"), 32),
    )
    order = (
        ("level", "modulus", "verification", "route")
        if csharp
        else ("level", "verification", "route", "modulus")
    )
    work, failure = 0, None
    for name in order:
        yes, fee = checks[name]
        work += fee + 2
        if not yes:
            failure = name
            break
    if failure is None:
        work += 1 + 10
    else:
        work += 2
    allowance = level_budget(n) + checks["modulus"][1] + charge(ver, 0) + 44 + 10
    assert work <= allowance
    return failure, observed, work, allowance


def trim_model(rows):
    values, work = [], 1
    totals = Counter(trimChecks=0, pops=0, copied=0, reverseRows=len(rows))
    for stored, row in enumerate(rows):
        count, paid = len(row), 0
        while True:
            totals["trimChecks"] += 1
            paid += charge(count, 0) + 3
            if count == 0:
                break
            value = row[count - 1]
            paid += charge(count, 1) + charge(value, 0) + 5
            if value:
                break
            paid += charge(count, 1) + 3
            totals["pops"] += 1
            count -= 1
        paid += (
            1
            + sum(
                (i + 1) * (abs(v).bit_length() + 1) + charge(i + 1, 1) + 6
                for i, v in enumerate(row[:count])
            )
            + 8
        )
        totals["copied"] += count
        work += paid + 2 * (stored + 1) + charge(stored, 1) + charge(stored + 1, 0) + 8
        values.append(row[:count])
    count = len(rows)
    work += (
        sum(
            charge(i, 1) + charge(i, count) + charge(count - 1 - i, 1) + 12
            for i in range(count)
        )
        + charge(count, 1)
        + charge(count, count)
        + 7
    )
    assert totals["copied"] + totals["pops"] == sum(map(len, rows))
    assert totals["trimChecks"] == totals["pops"] + count
    return values[::-1], work, totals


def normalization_budget(count, width, bits):
    def unit(b, w):
        return (2 * (b + w + 2) + 1) ** 2

    row = (
        (width + 1) * (5 * unit(bits, width.bit_length()) + 20)
        + width * (width * (bits + 1) + unit(bits, width.bit_length()) + 6)
        + 1
        + 8
    )
    index = (2 * (count.bit_length() + 2) + 1) ** 2
    append = 2 * count + 2 * index + 8
    reverse = count * (4 * index + 12) + 2 * index + 7
    return count * (row + append) + 1 + reverse


class Observation:
    def __init__(self):
        self.data = fresh_observation()

    def phase(self, name):
        self.data["phase"] = name

    def level_guard(self, n, d):
        self.data["levelChecks"] += 1
        active = d * d <= n
        self.data["levelTests"] += int(active)
        return active

    def level_remainder(self, n, d):
        zero = n % d == 0
        if zero:
            self.data["factor"] = d
        return zero

    def increment(self):
        self.data["levelIncrements"] += 1

    def capture(self, rows):
        self.data["rawRows"] = [[str(v) for v in row] for row in rows]
        self.phase("post")

    def trim_test(self, row):
        self.data["trimChecks"] += 1
        zero = bool(row) and row[-1] == 0
        self.data["pops"] += int(zero)
        return zero

    def copied(self, row):
        self.data["copied"] += len(row)


def statement(code):
    return ast.parse(code).body[0]


def python_functions(obs):
    ns = dict(eta_modular.__dict__, obs=obs)
    original_ring = eta_modular._SeriesRing

    class Ring(original_ring):
        def multiply(self, left, right, precision):
            obs.data["multiplyCalls"] += 1
            return super().multiply(left, right, precision)

        def divide(self, value, divisor):
            if obs.data["phase"] == "denominator":
                obs.data["denominators"].append(divisor)
            return super().divide(value, divisor)

    ns["_SeriesRing"] = Ring
    original_extract = eta_modular._extract_j_rows

    def extract(*args):
        obs.data["extractorCalls"] += 1
        return original_extract(*args)

    ns["_extract_j_rows"] = extract
    trial = ast.parse(inspect.getsource(schoof_primes.trial_prime)).body[0]
    loop = next(item for item in trial.body if isinstance(item, ast.While))
    loop.test = ast.parse("obs.level_guard(value, divisor)", mode="eval").body
    loop.body[0].test = ast.parse(
        "obs.level_remainder(value, divisor)", mode="eval"
    ).body
    loop.body.append(statement("obs.increment()"))
    code = ast.fix_missing_locations(ast.Module(body=[trial], type_ignores=[]))
    exec(compile(code, "<literal trial prime>", "exec"), ns)
    functions = []
    for name in ("_eta_unit", "_j_unit", "eta_modular_relation"):
        node = ast.parse(inspect.getsource(getattr(eta_modular, name))).body[0]
        if name != "eta_modular_relation":
            key = "etaCalls" if name == "_eta_unit" else "jCalls"
            node.body.insert(0, statement(f"obs.data['{key}'] += 1"))
        else:
            original = copy.deepcopy(
                node.body[1] if isinstance(node.body[0], ast.Expr) else node.body[0]
            )
            original.body = [ast.Return(value=ast.Constant(False))]
            level = ast.FunctionDef(
                name="level_only",
                args=ast.arguments(
                    posonlyargs=[],
                    args=[ast.arg(arg="ell")],
                    vararg=None,
                    kwonlyargs=[],
                    kw_defaults=[],
                    kwarg=None,
                    defaults=[],
                ),
                body=[original, ast.Return(value=ast.Constant(True))],
                decorator_list=[],
            )
            functions.append(level)
            updated = []
            for item in node.body:
                phase = None
                if isinstance(item, ast.If):
                    names = {
                        n.id for n in ast.walk(item.test) if isinstance(n, ast.Name)
                    }
                    if "verification_terms" in names:
                        phase = "verification"
                    if "newton_order" in names:
                        phase = (
                            "core"
                            if isinstance(item.test, ast.Compare)
                            and isinstance(item.test.ops[0], ast.Eq)
                            else "route"
                        )
                if isinstance(item, ast.Assign) and isinstance(
                    item.targets[0], ast.Name
                ):
                    target = item.targets[0].id
                    phase = dict(ring="modulus", s="parameters").get(target, phase)
                    if target == "canonical":
                        updated.append(statement("obs.capture(rows)"))
                if isinstance(item, ast.For) and isinstance(item.target, ast.Name):
                    if item.target.id == "divisor":
                        phase = "denominator"
                    if item.target.id == "row":
                        for nested in item.body:
                            if isinstance(nested, ast.While):
                                nested.test = ast.parse(
                                    "obs.trim_test(row)", mode="eval"
                                ).body
                        item.body.append(statement("obs.copied(row)"))
                if phase is not None:
                    updated.append(statement(f"obs.phase('{phase}')"))
                if isinstance(item, ast.Return):
                    updated.append(
                        statement("obs.data['reverseRows'] = len(canonical)")
                    )
                updated.append(item)
            node.body = updated
        functions.append(node)
    code = ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[]))
    exec(compile(code, "<literal eta generator>", "exec"), ns)
    return ns["eta_modular_relation"], ns["level_only"]


def python_actual(request):
    obs = Observation()
    generate, level = python_functions(obs)
    if request.get("kind") == "level":
        return dict(level=level(request["ell"]), observation=obs.data)
    try:
        value = generate(
            request["ell"],
            modulus=None if request["modulus"] is None else int(request["modulus"]),
            verification_terms=request["verification"],
            newton_order=request["route"],
        )
        obs.phase("done")
        return dict(
            ok=True,
            data=dict(
                ell=value.ell,
                s=value.s,
                v=value.pole_order,
                rows=[[str(v) for v in row] for row in value.coefficients],
                modulus=None if value.modulus is None else str(value.modulus),
                checked=value.checked_positive_terms,
            ),
            observation=obs.data,
        )
    except (ValueError, ArithmeticError) as error:
        return dict(
            ok=False, phase=obs.data["phase"], observation=obs.data, error=str(error)
        )


def replace_once(source, before, after):
    assert source.count(before) == 1, before
    return source.replace(before, after)


def harness(work):
    source = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    source = replace_once(source, "(ell & 1) != 0", "NativeCounters.Odd(ell)")
    source = replace_once(
        source,
        "for (int d = 2; prime && d <= ell / d; ++d) prime = ell % d != 0;",
        "for (int d = 2; prime && NativeCounters.LevelGuard(ell,d); d=NativeCounters.Increment(d)) prime=NativeCounters.Nonzero(ell,d);",
    )
    level = source[
        source.index("        bool prime =") : source.index("        if (!prime)")
    ]
    for signature, inserted in (
        ("internal BigInteger[] Multiply(", "NativeCounters.MultiplyCalls++;"),
        (
            "internal BigInteger Divide(",
            'if (NativeCounters.Phase=="denominator") NativeCounters.Denominators.Add(divisor);',
        ),
        ("private static BigInteger[] EtaUnit(", "NativeCounters.EtaCalls++;"),
        ("private static BigInteger[] JUnit(", "NativeCounters.JCalls++;"),
        (
            "private static List<BigInteger[]> ExtractJRows(",
            "NativeCounters.ExtractorCalls++;",
        ),
    ):
        start = source.index(signature)
        opening = source.index("{", start)
        source = (
            source[: opening + 1] + "\n            " + inserted + source[opening + 1 :]
        )
    for ending, phase in (
        (
            'if (!prime) throw new ArgumentException("ell must be an odd prime.", nameof(ell));',
            "modulus",
        ),
        (
            "if (modulus is { } m && m < 2) throw new ArgumentOutOfRangeException(nameof(modulus));",
            "verification",
        ),
        (
            "if (verificationTerms < 0) throw new ArgumentOutOfRangeException(nameof(verificationTerms));",
            "route",
        ),
        ("throw new ArgumentOutOfRangeException(nameof(newtonOrder));", "denominator"),
    ):
        source = replace_once(
            source, ending, ending + f'\n        NativeCounters.Phase="{phase}";'
        )
    source = replace_once(
        source,
        "        int s = 1;",
        '        NativeCounters.Phase="parameters";\n        int s = 1;',
    )
    source = replace_once(
        source,
        "        List<BigInteger[]> rows;",
        '        NativeCounters.Phase="core";\n        List<BigInteger[]> rows;',
    )
    source = replace_once(
        source,
        "        var canonical = new List<BigInteger[]>();",
        '        NativeCounters.Phase="post";\n        NativeCounters.RawRows=rows.Select(row => (BigInteger[])row.Clone()).ToArray();\n        var canonical = new List<BigInteger[]>();',
    )
    source = replace_once(
        source,
        "while (length > 0 && row[length - 1].IsZero) --length;",
        "while (NativeCounters.Trim(row,length)) --length;",
    )
    source = replace_once(
        source,
        "            canonical.Add(row.Take(length).ToArray());",
        "            NativeCounters.Copied+=length;\n            canonical.Add(row.Take(length).ToArray());",
    )
    source = replace_once(
        source,
        "        canonical.Reverse();",
        "        NativeCounters.ReverseRows=canonical.Count;\n        canonical.Reverse();",
    )
    closing = source.rfind("}")
    source = (
        source[:closing]
        + "\n    internal static bool LevelOnly(int ell)\n    {\n"
        + level
        + "        return prime;\n    }\n"
        + source[closing:]
    )
    (work / "EtaModular.cs").write_text(source, encoding="utf8", newline="\n")
    (work / "Counters.cs").write_text(
        r"""
using System.Numerics;
using System.Globalization;
namespace Cryptopals.Set8;
internal static class NativeCounters
{
    internal static string Phase="level";
    internal static int LevelChecks,LevelTests,LevelIncrements;
    internal static int? Factor;
    internal static List<int> Denominators=[];
    internal static int EtaCalls,JCalls,MultiplyCalls,ExtractorCalls,TrimChecks,Pops,Copied,ReverseRows;
    internal static BigInteger[][]? RawRows;
    internal static void Reset()
    {
        Phase="level"; LevelChecks=LevelTests=LevelIncrements=0; Factor=null;
        Denominators=[]; EtaCalls=JCalls=MultiplyCalls=ExtractorCalls=TrimChecks=Pops=Copied=ReverseRows=0;
        RawRows=null;
    }
    internal static bool Odd(int n) { bool yes=(n&1)!=0; if (!yes) Factor=2; return yes; }
    internal static bool LevelGuard(int n,int d) { LevelChecks++; return d<=n/d; }
    internal static bool Nonzero(int n,int d) { LevelTests++; bool yes=n%d!=0; if (!yes) Factor=d; return yes; }
    internal static int Increment(int d) { LevelIncrements++; return d+1; }
    internal static bool Trim(BigInteger[] row,int length)
    { TrimChecks++; bool yes=length>0&&row[length-1].IsZero; if (yes) Pops++; return yes; }
    internal static object Snapshot() => new {
        phase=Phase,levelChecks=LevelChecks,levelTests=LevelTests,levelIncrements=LevelIncrements,factor=Factor,
        denominators=Denominators.ToArray(),etaCalls=EtaCalls,jCalls=JCalls,multiplyCalls=MultiplyCalls,
        extractorCalls=ExtractorCalls,rawRows=RawRows?.Select(row=>row.Select(v=>v.ToString(CultureInfo.InvariantCulture)).ToArray()).ToArray(),
        trimChecks=TrimChecks,pops=Pops,copied=Copied,reverseRows=ReverseRows
    };
}
""",
        encoding="utf8",
        newline="\n",
    )
    (work / "Program.cs").write_text(
        r"""
using System.Numerics;
using System.Text.Json;
using System.Globalization;
using Cryptopals.Set8;
var requests=JsonDocument.Parse(File.ReadAllText(args[0])).RootElement;
var replies=new List<object>();
foreach (var request in requests.EnumerateArray())
{
    NativeCounters.Reset();
    int ell=request.GetProperty("ell").GetInt32();
    if (request.TryGetProperty("kind",out var kind)&&kind.GetString()=="level")
    { bool yes=EtaModular.LevelOnly(ell); replies.Add(new { level=yes,observation=NativeCounters.Snapshot() }); continue; }
    try
    {
        var raw=request.GetProperty("modulus");
        BigInteger? modulus=raw.ValueKind==JsonValueKind.Null ? null : BigInteger.Parse(raw.GetString()!,CultureInfo.InvariantCulture);
        int verification=request.GetProperty("verification").GetInt32();
        var route=request.GetProperty("route").GetString();
        var order=route=="series" ? EtaModular.NewtonOrder.Series : route=="polynomial" ? EtaModular.NewtonOrder.Polynomial : (EtaModular.NewtonOrder)2;
        var value=EtaModular.Generate(ell,modulus,verification,order);
        NativeCounters.Phase="done";
        replies.Add(new { ok=true,data=new { ell=value.Ell,s=value.S,v=value.PoleOrder,
            rows=value.Coefficients.Select(row=>row.Select(v=>v.ToString(CultureInfo.InvariantCulture)).ToArray()).ToArray(),
            modulus=value.Modulus?.ToString(CultureInfo.InvariantCulture),@checked=value.CheckedPositiveTerms },observation=NativeCounters.Snapshot() });
    }
    catch (Exception error)
    { replies.Add(new { ok=false,phase=NativeCounters.Phase,observation=NativeCounters.Snapshot(),error=error.GetType().Name+": "+error.Message }); }
}
File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
""",
        encoding="utf8",
        newline="\n",
    )
    project = work / "EtaGeneratorMath.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup></Project>\n',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear/></packageSources></configuration>\n",
        encoding="utf8",
    )
    return project, config


def expected_public(request, csharp, totals):
    failure, observed, guarded, guard_bound = guard_model(request, csharp)
    if failure is not None:
        observed["phase"] = failure
        totals.update(
            guardRejections=1,
            generatedWork=guarded + 2,
            budgetAllowance=guard_bound + 2,
        )
        return dict(ok=False, phase=failure, observation=observed)
    ell, verification = request["ell"], request["verification"]
    modulus = None if request["modulus"] is None else int(request["modulus"])
    count = ell + 1
    paid, rejected = 0, None
    for j in range(1, count + 1):
        observed["denominators"].append(j)
        answer, _, fee, _ = division.model_divide(0, j, modulus, csharp)
        paid += fee + 4
        if answer is None:
            rejected = j
            break
    if rejected is None:
        paid += 1
    denominator_bound = (
        count * (division.division_budget(modulus, 0, count.bit_length()) + 4) + 1
    )
    assert paid <= denominator_bound
    expected, source_prices = core.reference_core(request, csharp)
    prepared = core.preparation(ell, verification, modulus, csharp)[0]
    _, _, incoming, basis = core.original_bounds(ell, prepared, modulus)
    v, p, s = prepared["v"], prepared["precision"], prepared["s"]
    bits = (
        incoming + (v + 1) * (basis + 1)
        if modulus is None
        else max(incoming, modulus.bit_length())
    )
    normalized_bound = normalization_budget(ell + 2, v + 1, bits)
    metadata = charge(p, v) + charge(p - v, 1) + 16
    allowance = (
        guard_bound
        + denominator_bound
        + source_prices["fullOriginalBudget"]
        + normalized_bound
        + metadata
        + 6
        + 2
    )
    if rejected is not None:
        assert guarded + paid + 4 <= allowance
        observed["phase"] = "denominator"
        totals.update(
            denominatorRejections=1,
            generatedWork=guarded + paid + 4,
            budgetAllowance=allowance,
            denominatorChecks=len(observed["denominators"]),
        )
        return dict(ok=False, phase="denominator", observation=observed)
    assert not expected["data"]["rejected"]
    raw = [[int(v) for v in row] for row in expected["data"]["rows"]]
    assert len(raw) == ell + 2
    assert all(len(row) == i * v // ell + 1 for i, row in enumerate(raw))
    assert max(abs(value).bit_length() for row in raw for value in row) <= bits
    rows, emitted, post = trim_model(raw)
    assert emitted <= normalized_bound

    def power_calls(n):
        return n.bit_count() + max(n.bit_length() - 1, 0)

    observed.update(
        phase="done",
        etaCalls=2,
        jCalls=1,
        extractorCalls=1,
        multiplyCalls=(
            1
            + power_calls(2 * s)
            + 2 * count
            + sum(power_calls(s * i) for i in range(1, count + 1))
            + 10
            + sum(power_calls(d) for d in range(v + 1))
            + count * (count + 1) // 2
        ),
        rawRows=[[str(value) for value in row] for row in raw],
        **post,
    )
    work = (
        guarded + paid + source_prices["fullGeneratedWork"] + emitted + metadata + 6 + 2
    )
    assert work <= allowance
    data = dict(
        ell=ell,
        s=s,
        v=v,
        rows=[[str(v) for v in row] for row in rows],
        modulus=request["modulus"],
        checked=verification + 1,
    )
    assert rows[-1] == [1] and all(not row or row[-1] != 0 for row in rows)
    totals.update(
        successes=1,
        generatedWork=work,
        budgetAllowance=allowance,
        denominatorChecks=count,
        trimChecks=post["trimChecks"],
        pops=post["pops"],
        copied=post["copied"],
        reverseRows=post["reverseRows"],
    )
    return dict(ok=True, data=data, observation=observed)


def cases():
    level = [
        dict(kind="level", ell=n)
        for n in list(range(-8, 2049))
        + [65535, 65537, 104729, 100000001, 2147483646, 2147483647]
    ]
    genuine = core.cases()
    invalid = [
        dict(
            ell=n, verification=ver, modulus=None if m is None else str(m), route=route
        )
        for n in (-2147483648, -1, 0, 1, 2, 3, 8, 9, 15)
        for ver in (-1, 0)
        for m in (None, -2, 0, 1, 4, 101)
        for route in ("series", "polynomial", "invalid")
        if n != 3 or ver < 0 or (m is not None and m < 2) or route == "invalid"
    ]
    boundaries = [
        dict(
            ell=2147483647, verification=2, modulus="2", route="series", boundary=True
        ),
        dict(
            ell=3, verification=2147483647, modulus=None, route="series", boundary=True
        ),
    ]
    return level + genuine + invalid + boundaries


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    component_name = "docs/benchmarks/sea-eta-newton-composition-checks.json"
    component = json.loads((ROOT / component_name).read_text(encoding="utf8"))
    assert component["passed"] and component["callsPerHost"] == 140
    assert all(
        sha256((ROOT / n).read_bytes()).hexdigest() == h
        for n, h in component["sourceSha256"].items()
    )
    work = ROOT / "outputs/research/sea-eta-generator"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    requests = cases()
    inputs, outputs = work / "cases.json", work / "replies.json"
    inputs.write_text(json.dumps(requests), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command(
        "dotnet",
        "build",
        project,
        "--no-restore",
        "--verbosity",
        "quiet",
        "-p:UseSharedCompilation=false",
    )
    command("dotnet", work / "bin/Debug/net10.0/EtaGeneratorMath.dll", inputs, outputs)
    replies = json.loads(outputs.read_text(encoding="utf8"))
    assert len(replies) == len(requests)
    totals = dict(python=Counter(), csharp=Counter())
    replay, paired = sha256(), {}
    for request, cs in zip(requests, replies, strict=True):
        if request.get("boundary"):
            assert (
                not cs["ok"]
                and cs["phase"] == "parameters"
                and "OverflowException" in cs["error"]
            ), (request, cs)
            assert (
                cs["observation"]["etaCalls"] == cs["observation"]["multiplyCalls"] == 0
            )
            totals["csharp"]["nativeOverflowBoundaries"] += 1
            replay.update(
                json.dumps(
                    [request, cs["phase"], cs["observation"]], sort_keys=True
                ).encode()
            )
            continue
        py = python_actual(request)
        for name, actual, csharp in (("python", py, False), ("csharp", cs, True)):
            if request.get("kind") == "level":
                accepted, observed, price = level_model(request["ell"], csharp)
                assert price <= level_budget(request["ell"])
                expected = dict(level=accepted, observation=observed)
                totals[name].update(
                    levelCalls=1,
                    levelTests=observed["levelTests"],
                    levelIncrements=observed["levelIncrements"],
                    levelWork=price,
                )
            else:
                expected = expected_public(request, csharp, totals[name])
                totals[name]["publicCalls"] += 1
            cleaned = {k: v for k, v in actual.items() if k != "error"}
            assert cleaned == expected, (name, request, cleaned, expected)
        if py.get("ok"):
            assert py == cs, request
            key = (request["ell"], request["verification"], request["modulus"])
            if key in paired:
                assert paired[key] == py["data"], request
            paired[key] = py["data"]
        replay.update(
            json.dumps(
                [
                    request,
                    {k: v for k, v in py.items() if k != "error"},
                    {k: v for k, v in cs.items() if k != "error"},
                ],
                sort_keys=True,
            ).encode()
        )
    assert pins == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        levelCallsPerHost=totals["python"]["levelCalls"],
        publicCallsPerHost=totals["python"]["publicCalls"],
        nativeOnlyOverflowCases=2,
        totals=totals,
        sourceSha256=pins,
        componentReceipt=component_name,
        componentReceiptSha256=sha256((ROOT / component_name).read_bytes()).hexdigest(),
        replaySha256=replay.hexdigest(),
        scope=(
            "Literal public eta generators, source-order signed argument rejection, all manual level prefixes including "
            "CSharp's final for increment after a discovered factor, early denominator rejection with no series allocation, "
            "both complete core orders, every final trim/copy and exact low-first arrays and metadata. Independent core "
            "references and existing source-pinned arithmetic-component evidence compose original-parameter complete prices. "
            "Two native overflow probes are outside the proved representable-input domain; Python does not allocate their "
            "enormous arrays. Prices are mathematical arithmetic/control/container units, not wall-clock or GC measurements. "
            "Complete SEA coefficient cost remains a separate gate."
        ),
    )
    path = ROOT / "docs/benchmarks/sea-eta-generator-checks.json"
    old = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in old.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS complete eta entries; {totals}")


if __name__ == "__main__":
    entrypoint(main)
