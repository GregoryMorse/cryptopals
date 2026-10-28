"""Check the separate j powers and saved-pivot extraction mathematics.

The isolated C# harness copies the literal arithmetic methods. Python uses
the original methods with observations inserted. Independent repeated
products check the basis; a source-order prefix model checks every raw
extraction write, its derived height, and the eager first failed residual.
This is a component check, not a claim that the entire Newton gate is closed.
"""

# Keep literal native statements readable.
# ruff: noqa: E501
from __future__ import annotations

import inspect
import json
import textwrap
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_sea_eta_seeds as seeds
import check_sea_series_arithmetic as primitives
from _common import ROOT, entrypoint
from check_schoof_integer_work import method
from check_schoof_newton_cache_work import command

from Python.Set8 import eta_modular

MODULES = (
    "SEAEtaNewtonWeights",
    "SEAEtaJBasisWork",
    "SEAEtaJBasisSemantics",
    "SEAEtaExtractionPrefix",
    "SEAEtaExtractionWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_eta_newton_kernels.py",)
        + seeds.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def event(kind, *values):
    return dict(kind=kind, values=list(map(str, values)))


def harness(work):
    project, config = primitives.harness(work)
    original = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    source = original[: original.index("    internal static Relation Generate(")]
    source = source.replace("namespace Cryptopals.Set8;", "")
    power = method(source, "        internal BigInteger[] Power(")
    observed = power.replace("{", '{ Observe.Add("power",exponent,precision);', 1)
    observed = seeds.replace_once(
        observed,
        "while (exponent != 0)\n            {",
        'while (exponent != 0)\n            { Observe.Add("round",exponent);',
    )
    source = seeds.replace_once(source, power, observed)
    write = "residual[k + shift] = ring.Reduce(residual[k + shift] - value * jPowers[degree][k]);"
    source = seeds.replace_once(
        source,
        write,
        "{ BigInteger before=residual[k+shift], basis=jPowers[degree][k]; "
        + write
        + ' Observe.Add("write",i,degree,shift,k,value,basis,before,before-value*basis,residual[k+shift]); }',
    )
    source = seeds.replace_once(
        source,
        "residual.Any(value => !value.IsZero)",
        "residual.Select((value,index)=>(value,index)).Any(cell=>Observe.Nonzero(cell.index,cell.value))",
    )
    basis = original[
        original.index(
            "        BigInteger[] jUnit = JUnit(ring, precision);"
        ) : original.index("        List<BigInteger[]> rows;")
    ]
    basis = seeds.replace_once(
        basis,
        "        BigInteger[][] jPowers",
        "        Observe.Events.Clear();\n        BigInteger[][] jPowers",
    )
    bridge = (
        """
    internal static string[] Text(BigInteger[] values)=>values.Select(x=>x.ToString()).ToArray();
    internal static BigInteger[] Read(JsonElement values)=>values.EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
    internal static object Run(JsonElement request) {
      int precision=request.GetProperty("precision").GetInt32();
      BigInteger? modulus=request.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(request.GetProperty("modulus").GetString()!);
      var ring=new SeriesRing(modulus);
      if(request.GetProperty("op").GetString()=="basis") {
        int v=request.GetProperty("degree").GetInt32();
"""
        + basis
        + """
        return new{jUnit=Text(jUnit),jPowers=jPowers.Select(Text).ToArray()};
      }
      var series=request.GetProperty("series").EnumerateArray().Select(Read).ToArray();
      var weights=request.GetProperty("weights").EnumerateArray().Select(x=>x.GetInt32()).ToArray();
      var basisRows=request.GetProperty("basis").EnumerateArray().Select(Read).ToArray();
      try {return new{rows=ExtractJRows(ring,series,weights,basisRows,precision).Select(Text).ToArray(),rejected=false};}
      catch(ArithmeticException) {return new{rows=(string[][]?)null,rejected=true};}
    }
}
static class Observe {
  internal static readonly List<object> Events=new();
  internal static void Add(string kind,params BigInteger[] values)=>Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});
  internal static bool Nonzero(int index,BigInteger value) {Add("scan",index,value);return !value.IsZero;}
}
static class Program {
  static void Main(string[] args) {
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var request in document.RootElement.EnumerateArray()) {
      Observe.Events.Clear();
      object data=EtaModular.Run(request);
      replies.Add(new{data,events=Observe.Events.ToArray()});
    }
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    )
    (work / "Program.cs").write_text(
        "using System.Text.Json;\n" + source + bridge, encoding="utf8", newline="\n"
    )
    return project, config


def python_functions(events):
    def add(kind, *values):
        events.append(event(kind, *values))

    namespace = dict(eta_modular.__dict__, record=add)
    power = textwrap.dedent(inspect.getsource(eta_modular._SeriesRing.power))
    power = seeds.replace_once(
        power,
        "    result = [1]",
        '    record("power",exponent,precision)\n    result = [1]',
    )
    power = seeds.replace_once(
        power,
        "    while exponent:\n",
        '    while exponent:\n        record("round",exponent)\n',
    )
    exec(compile(power, "<observed native series power>", "exec"), namespace)

    class Ring(eta_modular._SeriesRing):
        pass

    Ring.power = namespace["power"]

    def scan(index, value):
        add("scan", index, value)
        return bool(value)

    namespace["record_scan"] = scan
    extract = textwrap.dedent(inspect.getsource(eta_modular._extract_j_rows))
    write = """                residual[k + shift] = ring.reduce(
                    residual[k + shift] - value * j_powers[degree][k]
                )"""
    extract = seeds.replace_once(
        extract,
        write,
        "                before = residual[k + shift]\n"
        + write
        + '\n                record("write",i,degree,shift,k,value,j_powers[degree][k],before,before-value*j_powers[degree][k],residual[k+shift])',
    )
    extract = seeds.replace_once(
        extract,
        "if any(residual):",
        "if any(record_scan(n, value) for n, value in enumerate(residual)):",
    )
    exec(compile(extract, "<observed native j extraction>", "exec"), namespace)
    return Ring, namespace["_extract_j_rows"]


def reference_basis(precision, degree, modulus):
    unit = seeds.j_reference(precision)
    powers = [seeds.repeated_power(unit, d, precision) for d in range(degree + 1)]
    reduce = (lambda x: x) if modulus is None else (lambda x: x % modulus)
    return dict(
        jUnit=list(map(lambda x: str(reduce(x)), unit)),
        jPowers=[[str(reduce(x)) for x in row] for row in powers],
    )


def cases():
    result = []
    for precision in (1, 2, 5, 12, 24):
        for degree in sorted({0, min(4, precision - 1)}):
            for modulus in (None, 4, 9, 101):
                common = dict(
                    precision=precision,
                    modulus=None if modulus is None else str(modulus),
                )
                result.append(dict(common, op="basis", degree=degree))
                basis = reference_basis(precision, degree, modulus)["jPowers"]
                weights = sorted({0, degree})
                rows = []
                for weight in weights:
                    coefficients = [
                        (-1) ** d * (2 ** (7 * d) + 3 * d) for d in range(weight + 1)
                    ]
                    row = [
                        sum(
                            coefficients[d] * int(basis[d][n - (weight - d)])
                            for d in range(weight + 1)
                            if weight - d <= n
                        )
                        for n in range(precision)
                    ]
                    rows.append(
                        [str(x if modulus is None else x % modulus) for x in row]
                    )
                result.append(
                    dict(
                        common, op="extract", basis=basis, weights=weights, series=rows
                    )
                )
                if precision > degree + 1:
                    bad = [row.copy() for row in rows]
                    bad[-1][degree + 1] = str(int(bad[-1][degree + 1]) + 1)
                    result.append(
                        dict(
                            common,
                            op="extract",
                            basis=basis,
                            weights=weights + [0],
                            series=bad + [["0"] * precision],
                        )
                    )
    return result


def extraction_model(request, stats):
    p, modulus = request["precision"], request["modulus"]
    modulus = None if modulus is None else int(modulus)
    reduce = (lambda x: x) if modulus is None else (lambda x: x % modulus)
    basis = [list(map(int, row)) for row in request["basis"]]
    events, rows = [], []
    for i, (weight, incoming) in enumerate(
        zip(request["weights"], request["series"], strict=True)
    ):
        residual, row = list(map(int, incoming)), [0] * (weight + 1)
        for degree in range(weight, -1, -1):
            shift = weight - degree
            saved, original = residual[shift], residual.copy()
            row[degree] = saved
            rbits = max((abs(x).bit_length() for x in original), default=0)
            bbits = max((abs(x).bit_length() for x in basis[degree]), default=0)
            width = rbits + bbits + 1
            for k in range(p - shift):
                target, b = k + shift, basis[degree][k]
                assert residual[target] == original[target]
                raw = original[target] - saved * b
                assert abs(saved * b).bit_length() <= rbits + bbits
                assert abs(raw).bit_length() <= width
                residual[target] = reduce(raw)
                events.append(
                    event(
                        "write",
                        i,
                        degree,
                        shift,
                        k,
                        saved,
                        b,
                        original[target],
                        raw,
                        residual[target],
                    )
                )
                assert residual[shift] == 0  # A freshly read pivot here would be wrong.
                assert residual[:shift] == original[:shift]
                if modulus is None:
                    assert (
                        max(map(lambda x: abs(x).bit_length(), residual), default=0)
                        <= width
                    )
                stats["writes"] += 1
                stats["maximumRawBits"] = max(
                    stats["maximumRawBits"], abs(raw).bit_length()
                )
            assert residual[: shift + 1] == [0] * (shift + 1)
        for n, value in enumerate(residual):
            events.append(event("scan", n, value))
            stats["residualCells"] += 1
            if value:
                stats["rejections"] += 1
                return dict(data=dict(rows=None, rejected=True), events=events)
        rows.append(list(map(str, row)))
    return dict(data=dict(rows=rows, rejected=False), events=events)


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    work = ROOT / "outputs/research/sea-eta-newton-kernels"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    requests = cases()
    inputs, outputs = work / "cases.json", work / "replies.json"
    inputs.write_text(json.dumps(requests), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    native = json.loads(outputs.read_text(encoding="utf8"))
    events, stats, replay = [], Counter(), sha256()
    Ring, extract = python_functions(events)
    for request, cs in zip(requests, native, strict=True):
        events.clear()
        p = request["precision"]
        m = None if request["modulus"] is None else int(request["modulus"])
        ring = Ring(m)
        if request["op"] == "basis":
            unit = eta_modular._j_unit(ring, p)
            events.clear()
            degree = request["degree"]
            powers = [ring.power(unit, d, p) for d in range(degree + 1)]
            data = dict(
                jUnit=list(map(str, unit)),
                jPowers=[list(map(str, row)) for row in powers],
            )
            assert data == reference_basis(p, degree, m)
            assert [
                int(e["values"][0]) for e in events if e["kind"] == "power"
            ] == list(range(degree + 1))
            assert sum(e["kind"] == "round" for e in events) == sum(
                d.bit_length() for d in range(degree + 1)
            )
            assert all(row[0] == 1 for row in powers)
            expected = dict(data=data, events=events.copy())
            stats["basisCalls"] += 1
            stats["separatePowers"] += degree + 1
        else:
            try:
                rows = extract(
                    ring,
                    [list(map(int, row)) for row in request["series"]],
                    request["weights"],
                    [list(map(int, row)) for row in request["basis"]],
                    p,
                )
                data = dict(rows=[list(map(str, row)) for row in rows], rejected=False)
            except ArithmeticError:
                data = dict(rows=None, rejected=True)
            expected = extraction_model(request, stats)
            assert dict(data=data, events=events.copy()) == expected
            stats["extractionCalls"] += 1
        assert cs == expected, (request, "literal C#/Python states differ")
        replay.update(
            json.dumps(
                [request, expected, cs], sort_keys=True, separators=(",", ":")
            ).encode()
        )
    assert pins == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(requests),
        totals=stats,
        replaySha256=replay.hexdigest(),
        sourceSha256=pins,
        scope="Separate binary j-basis powers and saved-pivot extraction kernels. Independent repeated products check integer and composite-ring basis coefficients. Every literal raw write, untouched cell, linear per-degree height bound, cleared pivot, eager residual scan and first rejected outer row agrees. This does not close both Newton recurrences, whole extraction work, or the parent eta/SEA gates.",
    )
    path = ROOT / "docs/benchmarks/sea-eta-newton-kernel-checks.json"
    previous = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(requests)} native calls per host; {dict(stats)}")


if __name__ == "__main__":
    entrypoint(main)
