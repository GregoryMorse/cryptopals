"""Check literal memo schedules against manual caches and both native routes."""

# Literal native source slices preserve source formatting.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import json
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command
from check_schoof_quotient_work import source_slice

from Python.Set8 import division_polynomials as polys

MODULES = (
    "SchoofRecurrenceSchedule",
    "SchoofRecurrenceCover",
    "SchoofMemoScheduleWork",
    "SchoofMemoScheduleMeaning",
    "SchoofMemoLookupWork",
    "SchoofDivisionFreeMemo",
    "SchoofDivisionMemoBounds",
    "SchoofMemoSessionWork",
)
SOURCES = (
    "scripts/check_schoof_memo_schedule_work.py",
    "scripts/check_schoof_newton_cache_work.py",
    "scripts/check_schoof_quotient_work.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
) + tuple(f"lean/{module}.lean" for module in MODULES)


def dependencies(route, n):
    if n <= 4:
        return []
    m = n // 2
    if n % 2:
        return [m + 2, m, m - 1, m + 1]
    if route == "tagged":
        return [m + 2, m - 1, m - 1, m - 2, m + 1, m + 1, m]
    return [m - 1, m - 1, m + 2, m - 2, m + 1, m + 1, m]


def cover(n):
    result = set()
    while True:
        result.update(range(max(0, n - 4), n + 5))
        if n <= 4:
            return result
        n //= 2


class ManualMemo:
    """Executable independent cache route: linear lookup and prepend insertion."""

    def __init__(self, initial, events):
        self.cells = list(initial.items())
        self.events = events
        self.pending = None
        self.extra_accesses = 0
        self.lookup_probes = 0
        self.lookup_work = 0

    def find(self, n):
        bits = max(n.bit_length(), *(key.bit_length() for key, _ in self.cells), 0)
        work = 1
        probes = 0
        found, value = False, None
        for key, candidate in self.cells:
            probes += 1
            work += (n.bit_length() + key.bit_length() + 1) ** 2 + 2
            if key == n:
                found, value = True, candidate
                break
        assert probes <= len(self.cells)
        assert work <= len(self.cells) * ((2 * bits + 1) ** 2 + 2) + 1
        self.lookup_probes += probes
        self.lookup_work += work
        return found, value, probes

    def __contains__(self, n):
        found, value, probes = self.find(n)
        self.events.append(["read", n, found, len(self.cells)])
        self.pending = (n, found, value, probes)
        return found

    def __getitem__(self, n):
        found, value, _ = self.find(n)
        assert found
        self.extra_accesses += 1
        return value

    def __setitem__(self, n, value):
        self.cells.insert(0, (n, value))
        self.events.append(["insert", n, len(self.cells)])


def instrument_python(route, events):
    function = (
        polys.division_polynomial
        if route == "tagged"
        else polys.division_polynomial_division_free
    )
    namespace = dict(function.__globals__)
    holders = []

    def cache_decorator(body):
        memo = ManualMemo({}, events)
        holders.append(memo)

        def cached(n):
            if n in memo:
                # functools.cache has one logical lookup; our reference cache
                # returns its found value directly, without a second search.
                return memo.pending[2]
            result = body(n)
            memo[n] = result
            return result

        return cached

    def manual(values):
        memo = ManualMemo(values, events)
        holders.append(memo)
        return memo

    namespace.update(cache=cache_decorator, ManualMemo=manual)
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    if route != "tagged":
        matches = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "memo"
        ]
        assert len(matches) == 1 and isinstance(matches[0].value, ast.Dict)
        matches[0].value = ast.Call(
            ast.Name("ManualMemo", ast.Load()), [matches[0].value], []
        )
    exec(
        compile(ast.fix_missing_locations(tree), "<manual memo source>", "exec"),
        namespace,
    )
    return namespace[function.__name__], holders


def reference_schedule(route, n, initial):
    cache = set(initial)
    events = []

    def visit(index):
        hit = index in cache
        events.append(["read", index, hit, len(cache)])
        if not hit:
            for child in dependencies(route, index):
                assert child < index
                visit(child)
            assert index not in cache
            cache.add(index)
            events.append(["insert", index, len(cache)])

    visit(n)
    reads = [event for event in events if event[0] == "read"]
    inserted = [event[1] for event in events if event[0] == "insert"]
    misses = sum(not event[2] for event in reads)
    assert misses == len(inserted) == len(set(inserted)) == len(cache) - len(initial)
    assert len(reads) <= 7 * misses + 1
    assert set(inserted) <= cover(n)
    assert all(key <= n for key in inserted)
    assert len(cover(n)) <= 9 * (n.bit_length() + 1)
    assert misses <= 9 * (n.bit_length() + 1)
    assert len(reads) <= 63 * (n.bit_length() + 1) + 1
    return events, cache


PROGRAM = r"""
using System.Numerics;
using System.Text.Json;
var requests = JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(args[0]));
List<object> results = [];
foreach (var session in requests.EnumerateArray()) {
 BigInteger p=BigInteger.Parse(session[0].GetString()!),a=BigInteger.Parse(session[1].GetString()!),b=BigInteger.Parse(session[2].GetString()!);
 DivisionPolynomials plain=new(p,a,b); ObservedDivisionPolynomials observed=new(p,a,b);
 foreach (var target in session[3].EnumerateArray()) {
  int n=target.GetInt32();
  foreach(bool free in new[]{false,true}) {
   Observe.Events=[];
   var expected=free?plain.OddDivisionFree(n):plain.Odd(n);
   var actual=free?observed.OddDivisionFree(n):observed.Odd(n);
   if(!expected.SequenceEqual(actual)) throw new Exception("instrumentation changed result");
   results.Add(new{result=actual.Select(x=>x.ToString()).ToArray(),events=Observe.Events});
  }
 }
}
Console.WriteLine(JsonSerializer.Serialize(results));
internal static class Observe {
 internal static List<object[]> Events=[];
 internal static void Read(int index,bool hit,int count)=>Events.Add(new object[]{"read",index,hit,count});
 internal static void Insert(int index,int count)=>Events.Add(new object[]{"insert",index,count});
}
"""


def harness(work):
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    field = source_slice(
        source,
        "internal sealed class PolynomialField(BigInteger prime)",
        "/// <summary>Odd division polynomials;",
    )
    division = source_slice(
        source,
        "internal sealed class DivisionPolynomials(",
        "internal readonly record struct TorsionElement(",
    )
    observed = division.replace(
        "class DivisionPolynomials(", "class ObservedDivisionPolynomials(", 1
    )
    replacements = {
        "        if (_cache.TryGetValue(index, out var cached)) return cached;": "        Observe.Read(index,_cache.ContainsKey(index),_cache.Count);\n        if (_cache.TryGetValue(index, out var cached)) return cached;",
        "        _cache[index] = result;": "        _cache[index] = result;\n        Observe.Insert(index,_cache.Count);",
        "            if (memo.TryGetValue(n, out BigInteger[]? cached)) return cached;": "            Observe.Read(n,memo.ContainsKey(n),memo.Count);\n            if (memo.TryGetValue(n, out BigInteger[]? cached)) return cached;",
        "            memo[n] = result;": "            memo[n] = result;\n            Observe.Insert(n,memo.Count);",
    }
    for old, new in replacements.items():
        assert observed.count(old) == 1
        observed = observed.replace(old, new)
    numbers = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    scalar = source_slice(
        numbers,
        "    public static BigInteger Mod(",
        "    public static BigInteger GcdManual(",
    )
    code = "using System.Numerics;\n" + field + division + observed
    code += "\ninternal static class NumberTheory{\n" + scalar + "}\n"
    (work / "Native.cs").write_text(code, encoding="utf8")
    (work / "Program.cs").write_text(PROGRAM, encoding="utf8")
    project = work / "MemoScheduleWork.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    return project, config, sha256((field + division + scalar).encode()).hexdigest()


def main():
    sys.setrecursionlimit(20000)
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    targets = [31, 1, 17, 31, 9, 23, 5, 3, 7, 11, 23]
    sessions = [
        [str(p), str(a), str(b), targets]
        for p in (5, 17, 257)
        for a, b in ((0, 0), (1, -2), (-(2**130) - 7, 2**132 + 3))
    ]
    work = ROOT / "outputs/research/schoof-memo-schedule-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = harness(work)
    matrix = work / "cases.json"
    matrix.write_text(json.dumps(sessions), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    result = subprocess.run(
        ["dotnet", str(work / "bin/Debug/net10.0/MemoScheduleWork.dll"), str(matrix)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    native = iter(json.loads(result.stdout))
    reads = inserts = python_extra = retained_hits = 0
    outputs = []
    manual_probes = manual_work = 0
    cached_value_checks = 0
    for p, a, b, indices in sessions:
        retained = set()
        for n in indices:
            for route in ("tagged", "divisionFree"):
                events = []
                fn, holders = instrument_python(route, events)
                coefficients = fn(n, int(a), int(b), int(p))
                ordinary = (
                    polys.division_polynomial
                    if route == "tagged"
                    else polys.division_polynomial_division_free
                )(n, int(a), int(b), int(p))
                assert coefficients == ordinary
                independent = polys.division_polynomial_division_free(
                    n, int(a), int(b), int(p)
                )
                assert coefficients == independent
                py_initial = set() if route == "tagged" else set(range(5))
                expected_events, after = reference_schedule(route, n, py_initial)
                assert events == expected_events
                assert {key for key, _ in holders[0].cells} == after
                extra = holders[0].extra_accesses
                assert extra == (
                    sum(e[2] for e in events if e[0] == "read")
                    if route != "tagged"
                    else 0
                )
                python_extra += extra
                manual_probes += holders[0].lookup_probes
                manual_work += holders[0].lookup_work
                for key, cached in holders[0].cells:
                    value = cached[0] if route == "tagged" else cached
                    assert len(value) <= key * key + 1
                    assert all(0 <= cell < int(p) for cell in value)
                    cached_value_checks += 1
                reply = next(native)
                assert tuple(map(int, reply["result"])) == coefficients
                cs_initial = retained if route == "tagged" else set(range(5))
                expected_cs, after_cs = reference_schedule(route, n, cs_initial)
                assert reply["events"] == expected_cs
                if route == "tagged":
                    retained_hits += bool(expected_cs[0][2])
                    retained = after_cs
                for stream in (events, expected_cs):
                    reads += sum(e[0] == "read" for e in stream)
                    inserts += sum(e[0] == "insert" for e in stream)
                outputs.append(list(coefficients))
    assert next(native, None) is None
    large_cases = 0
    max_bits = 0
    for n in [
        *range(1, 513),
        *(2**bits + 3 for bits in (31, 63, 127, 255, 511, 1023, 2047, 4095)),
    ]:
        for route in ("tagged", "divisionFree"):
            initial = set() if route == "tagged" else set(range(5))
            reference_schedule(route, n, initial)
            large_cases += 1
            max_bits = max(max_bits, n.bit_length())
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        scope="Literal dependency schedules, manual-cache parity, retained tagged C# sessions, finite cache-key and read bounds. No complete polynomial arithmetic or full Schoof/SEA bit-cost claim.",
        nativeCalls=len(outputs),
        cachedValueChecks=cached_value_checks,
        manualLookupProbes=manual_probes,
        manualLookupProjectedWork=str(manual_work),
        cachedValuesHaveDerivedDegreeAndHeightBounds=True,
        pythonCalls=len(outputs),
        freshPythonCalls=True,
        csharpSessions=len(sessions),
        retainedRootHits=retained_hits,
        logicalCacheReads=reads,
        cacheInsertions=inserts,
        pythonFreeExtraHitAccesses=python_extra,
        independentScheduleCases=large_cases,
        maximumScheduleIndexBits=max_bits,
        literalTaggedAndFreeChildOrder=True,
        repeatedEvenReadsRetained=True,
        manualListCacheRoute=True,
        originalEfficientCacheRoutesRetained=True,
        nativeSourceSha256=native_hash,
        outputSha256=sha256(
            json.dumps(outputs, separators=(",", ":")).encode()
        ).hexdigest(),
        sourceSha256=pins,
    )
    assert all(
        sha256((ROOT / n).read_bytes()).hexdigest() == h for n, h in pins.items()
    )
    destination = ROOT / "docs/benchmarks/schoof-memo-schedule-work-checks.json"
    destination.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
