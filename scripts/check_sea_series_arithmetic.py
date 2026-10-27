"""Literal eta-series products/reductions and integer inverse envelopes.

The C# private series class and Python class are copied from current source,
with arithmetic observations only. Product costs cover the complete source
boundary. Inverse observations validate the new coefficient/prefix bounds;
full inverse, power and division cost composition remains a separate gate.
"""

# Keep literal native source statements readable.
# ruff: noqa: E501
from __future__ import annotations

import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command

from Python.Set8.eta_modular import _SeriesRing
from Python.Set8.number_theory import inverse

MODULES = (
    "SEASeriesDotWork",
    "SEASeriesReductionWork",
    "SEASeriesMultiplyWork",
    "SEASeriesInverseBounds",
)
SOURCES = (
    "scripts/check_sea_series_arithmetic.py",
    "scripts/check_schoof_integer_work.py",
    "scripts/check_schoof_newton_cache_work.py",
    "Python/Set8/eta_modular.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/EtaModular.cs",
) + tuple(f"lean/{name}.lean" for name in MODULES)


def harness(work):
    source = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    start, end = (
        source.index("    private static BigInteger Mod("),
        source.index("    private static BigInteger[] EtaUnit("),
    )
    body = source[start:end].replace(
        "private sealed class SeriesRing", "internal sealed class SeriesRing"
    )
    multiplication = method(body, "        internal BigInteger[] Multiply(")
    needle = "if (!right[j].IsZero) result[i + j] += left[i] * right[j];"
    assert multiplication.count(needle) == 1
    observed = multiplication.replace(
        needle,
        'if (!right[j].IsZero) { Observe.Add("multiply",result[i+j],left[i],right[j],i,j); result[i+j]+=left[i]*right[j]; }',
    )
    body = body.replace(multiplication, observed)
    needle = "total += value[i] * result[n - i];"
    assert body.count(needle) == 1
    body = body.replace(
        needle,
        '{ Observe.Add("inverse",total,value[i],result[n-i],n,i); total+=value[i]*result[n-i]; }',
    )
    native = (
        "using System.Numerics;\nusing System.Text.Json;\nstatic class NativeSeries {\n"
        + body
        + "\n}\n"
        + """
static class Observe {
  internal static readonly List<object> Events=[];
  internal static void Add(string kind,params BigInteger[] values)=>Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});
}
static class Program {
  static BigInteger[] Values(JsonElement row,string name)=>row.GetProperty(name).EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
  static void Main(string[] args) {
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var row in document.RootElement.EnumerateArray()) {
      Observe.Events.Clear();
      BigInteger? modulus=row.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(row.GetProperty("modulus").GetString()!);
      var ring=new NativeSeries.SeriesRing(modulus);
      string op=row.GetProperty("op").GetString()!;
      var left=Values(row,"left");
      int precision=row.GetProperty("precision").GetInt32();
      try {
        BigInteger[] answer=op switch {
          "multiply"=>ring.Multiply(left,Values(row,"right"),precision),
          "inverse"=>ring.InverseUnit(left,precision),
          "reduce"=>left.Select(ring.Reduce).ToArray(),
          _=>throw new InvalidOperationException()
        };
        replies.Add(new{status="ok",values=answer.Select(x=>x.ToString()).ToArray(),events=Observe.Events.ToArray()});
      } catch(ArgumentException) {replies.Add(new{status="rejected",values=Array.Empty<string>(),events=Observe.Events.ToArray()});}
    }
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    )
    (work / "Program.cs").write_text(native, encoding="utf8", newline="\n")
    (work / "SeriesMath.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation></PropertyGroup></Project>\n',
        encoding="utf8",
    )
    (work / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>\n",
        encoding="utf8",
    )
    return work / "SeriesMath.csproj", work / "NuGet.Config"


def python_class():
    source = inspect.getsource(_SeriesRing)
    needle = "result[i + j] += a * b"
    assert source.count(needle) == 1
    source = source.replace(
        needle,
        'observe("multiply",result[i+j],a,b,i,j)\n                        ' + needle,
    )
    needle = "value[i] * result[n - i]"
    assert source.count(needle) == 1
    source = source.replace(needle, "observed_inverse(value[i], result[n-i], n, i)")
    events = []
    totals = {}

    def observe(kind, *values):
        events.append(dict(kind=kind, values=list(map(str, values))))

    def observed_inverse(a, b, n, i):
        current = totals.get(n, 0)
        observe("inverse", current, a, b, n, i)
        totals[n] = current + a * b
        return a * b

    namespace = dict(
        inverse=inverse, observe=observe, observed_inverse=observed_inverse
    )
    exec(compile(source, "<observed literal Python eta series>", "exec"), namespace)
    return namespace["_SeriesRing"], events, totals


def reduce_cost(value, modulus, csharp):
    if modulus is None:
        return value, 1
    if not csharp:
        return value % modulus, charge(value, modulus) + 3
    r = value % modulus if value >= 0 else -((-value) % modulus)
    shifted = r + modulus
    answer = shifted % modulus
    cost = (
        charge(value, modulus)
        + charge(r, modulus)
        + charge(shifted, modulus)
        + charge(modulus, 0)
        + 10
    )
    assert answer == value % modulus
    assert abs(r).bit_length() <= modulus.bit_length()
    assert abs(shifted).bit_length() <= modulus.bit_length() + 1
    return answer, cost


def dot(pairs, prefix=None):
    total, work, products = 0, 1, 0
    for a, b in pairs if prefix is None else pairs[:prefix]:
        work += charge(a, 0) + charge(b, 0) + 6
        if a and b:
            work += charge(a, b) + charge(total, a * b) + 6
            total += a * b
            products += 1
    return total, work, products


def products_model(left, right, precision, modulus, csharp):
    lh = max((abs(x).bit_length() for x in left), default=0)
    rh = max((abs(x).bit_length() for x in right), default=0)
    width = lh + rh + precision.bit_length()
    step_budget = 4 * (2 * width + 1) ** 2 + 12
    raw, dot_work = [], 0

    def get(values, i):
        return values[i] if i < len(values) else 0

    for n in range(precision):
        pairs = [(get(left, i), get(right, n - i)) for i in range(n + 1)]
        assert sum(abs(a * b) for a, b in pairs) < 2**width
        value, work, _ = dot(pairs)
        assert work <= (n + 1) * step_budget + 1
        for count in range(n + 2):
            assert abs(dot(pairs, count)[0]).bit_length() <= width
        raw.append(value)
        dot_work += work
    row_controls = 1
    for i, a in enumerate(left[:precision]):
        row_controls += 3 + (7 * min(len(right), precision - i) + 1 if a else 0)
    controls = 3 * precision + 2 * min(len(left), precision) + row_controls + 7
    control_budget = (precision + 1) * (7 * precision + 8) + 10
    assert controls <= control_budget
    reduction_budget = (
        1
        if modulus is None
        else 4 * (2 * (width + modulus.bit_length() + 2) + 1) ** 2 + 10
    )
    reduced = [reduce_cost(value, modulus, csharp) for value in raw]
    assert all(cost <= reduction_budget for _, cost in reduced)
    reduction_work = sum(cost + 2 for _, cost in reduced) + 1
    report = dot_work + controls + reduction_work + 4
    bound = (
        precision * (precision * step_budget + 1)
        + control_budget
        + precision * (reduction_budget + 2)
        + 1
        + 4
    )
    assert report <= bound
    return [value for value, _ in reduced], report, bound, controls, width


def cases():
    rows = []
    pairs = [
        ([], []),
        ([0] * 7, [0] * 9),
        ([1, 0, -1, 0, 1], [1, -1, 1]),
        ([2**256 + 1, -(2**256), 0, -7], [-(2**257), 0, 2**255 + 3]),
        ([-1, 2, -3, 4, -5, 6, -7, 8], [9, -8, 7, -6, 5]),
        ([1], []),
        ([], [1]),
        ([0, 0, 3], [0, -4, 0, 7]),
    ]
    for modulus in (None, 2, 5, 12, 101, 257):
        m = None if modulus is None else str(modulus)
        for precision in (0, 1, 2, 5, 11, 17):
            for left, right in pairs:
                rows.append(
                    dict(
                        op="multiply",
                        left=list(map(str, left)),
                        right=list(map(str, right)),
                        precision=precision,
                        modulus=m,
                    )
                )
        for unit in (
            [1],
            [1, 0, 0, 0],
            [1, -2, 3, -4],
            [1, 2**128 + 3, -(2**127), 0, 5],
            [],
            [2, 1],
        ):
            for precision in (1, 2, 7, 13):
                rows.append(
                    dict(
                        op="inverse",
                        left=list(map(str, unit)),
                        precision=precision,
                        modulus=m,
                    )
                )
        rows.append(
            dict(
                op="reduce",
                left=list(map(str, (-(2**512), -258, -257, -1, 0, 1, 257, 2**512 + 1))),
                precision=0,
                modulus=m,
            )
        )
    return rows


def verify(row, reply, csharp, totals):
    left = list(map(int, row["left"]))
    modulus = None if row["modulus"] is None else int(row["modulus"])
    precision = row["precision"]
    if row["op"] == "inverse" and (not left or left[0] != 1):
        assert reply["status"] == "rejected" and not reply["events"]
        totals["unitGuardRejections"] += 1
        return
    assert reply["status"] == "ok"
    values = list(map(int, reply["values"]))
    if row["op"] == "reduce":
        assert values == [reduce_cost(x, modulus, csharp)[0] for x in left]
        totals["reductions"] += len(left)
        return
    if row["op"] == "multiply":
        right = list(map(int, row["right"]))
        expected, cost, bound, controls, width = products_model(
            left, right, precision, modulus, csharp
        )
        assert values == expected and len(values) == precision
        raw = [0] * precision
        source_arithmetic = sum(charge(a, 0) for a in left[:precision])
        expected_events = []
        for i, a in enumerate(left[:precision]):
            if not a:
                continue
            for j, b in enumerate(right[: precision - i]):
                source_arithmetic += charge(b, 0)
                if b:
                    pairs = [
                        (
                            left[k] if k < len(left) else 0,
                            right[i + j - k] if i + j - k < len(right) else 0,
                        )
                        for k in range(i + j + 1)
                    ]
                    assert raw[i + j] == dot(pairs, i)[0]
                    assert abs(raw[i + j]).bit_length() <= width
                    expected_events.append(
                        dict(
                            kind="multiply",
                            values=list(map(str, (raw[i + j], a, b, i, j))),
                        )
                    )
                    source_arithmetic += charge(a, b) + charge(raw[i + j], a * b) + 6
                    raw[i + j] += a * b
        assert reply["events"] == expected_events
        source_reduction = sum(reduce_cost(x, modulus, csharp)[1] + 2 for x in raw) + 1
        assert source_arithmetic + controls + source_reduction + 4 <= cost <= bound
        totals["products"] += len(expected_events)
        totals["multiplications"] += 1
        totals["workAllowance"] += bound
        totals["maximumRawBits"] = max(totals["maximumRawBits"], width)
        return
    assert row["op"] == "inverse" and precision > 0
    result = [1] + [0] * (precision - 1)
    expected_events = []
    input_bits = max(abs(value).bit_length() for value in left)
    for n in range(1, precision):
        total = 0
        for i in range(1, min(n + 1, len(left))):
            expected_events.append(
                dict(
                    kind="inverse",
                    values=list(map(str, (total, left[i], result[n - i], n, i))),
                )
            )
            total += left[i] * result[n - i]
            if modulus is None:
                assert abs(total).bit_length() <= (input_bits + 1) * n
                totals["integerInversePrefixes"] += 1
        result[n] = -total if modulus is None else -total % modulus
        if modulus is None:
            assert abs(result[n]) <= (2**input_bits + 1) ** n
            assert abs(result[n]).bit_length() <= (input_bits + 1) * n + 1
        else:
            assert 0 <= result[n] < modulus
    assert values == result and reply["events"] == expected_events
    totals["unitInverseOutputs"] += len(result)


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/sea-series-arithmetic"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    rows = cases()
    inputs, outputs = work / "cases.json", work / "replies.json"
    inputs.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    native = json.loads(outputs.read_text(encoding="utf8"))
    observed_class, events, partials = python_class()
    totals = {host: Counter() for host in ("python", "csharp")}
    replay = []
    for row, cs in zip(rows, native, strict=True):
        events.clear()
        partials.clear()
        modulus = None if row["modulus"] is None else int(row["modulus"])
        ring = observed_class(modulus)
        left = list(map(int, row["left"]))
        try:
            if row["op"] == "multiply":
                answer = ring.multiply(
                    left, list(map(int, row["right"])), row["precision"]
                )
            elif row["op"] == "inverse":
                answer = ring.inverse_unit(left, row["precision"])
            else:
                answer = [ring.reduce(value) for value in left]
            py = dict(status="ok", values=list(map(str, answer)), events=events.copy())
        except ValueError:
            py = dict(status="rejected", values=[], events=events.copy())
        assert list(map(str, left)) == row["left"]
        verify(row, py, False, totals["python"])
        verify(row, cs, True, totals["csharp"])
        assert py == cs
        replay.append([row, py, cs])
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES
    }
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(rows),
        totals=totals,
        sourceSha256=pins,
        replaySha256=sha256(
            json.dumps(replay, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        scope="Literal eta series classes: every product update and coefficient accumulator, all truncation/zero branches, integer and composite/prime modular reductions, complete product arithmetic/control allowance and all output widths. Integer unit inverses check the derived geometric coefficient and every-prefix envelopes, including non-skipped zero products and rejected unit guards. Precision is positive for inversion. Full inverse, power and divide cost composition, relation extraction, SEA branch/controller cost and asymptotic bounds remain open. No compiler/ABI, protocol or probabilistic claim.",
    )
    destination = ROOT / "docs/benchmarks/sea-series-arithmetic-checks.json"
    previous = (
        json.loads(destination.read_text(encoding="utf8"))
        if destination.exists()
        else {}
    )
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        temporary = destination.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
        temporary.replace(destination)
    print(f"PASS {len(rows)} mathematical series calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
