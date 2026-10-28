"""Replay both complete eta cores on genuine original-input matrices.

Literal host preparation, Newton bodies and extraction methods are combined
without final trimming/reversal. The entry's denominator prelude is omitted
to exercise paid raw-core rejection; public-entry validation is the next gate.
Independent differential-series and dense-product references check values.
The complete mathematical prices use original-parameter envelopes throughout.
"""

from __future__ import annotations

# Literal C# observation replacements preserve the source statements.
# ruff: noqa: E501
import ast
import copy
import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from functools import cache
from hashlib import sha256

import check_sea_eta_extraction as extraction
import check_sea_eta_newton_kernels as kernels
import check_sea_eta_newton_work as newton
import check_sea_eta_power_sums as powers
import check_sea_eta_seeds as seeds
import check_sea_series_loops as loops
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command

from Python.Set8 import eta_modular

MODULES = (
    "SEAEtaNewtonTotalBridge",
    "SEAEtaNewtonSourceInputs",
    "SEAEtaNewtonHistoryBounds",
    "SEAEtaNewtonNormSource",
    "SEAEtaNewtonSourceExtraction",
    "SEAEtaNewtonPolynomialInputs",
    "SEAEtaNewtonCanonical",
    "SEAEtaNewtonPolynomialSource",
    "SEAEtaNewtonCoreWork",
    "SEAEtaNewtonCoreResults",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_eta_newton_composition.py",)
        + powers.SOURCES
        + kernels.SOURCES
        + extraction.SOURCES
        + newton.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def harness(work):
    project, config = newton.harness(work)
    path = work / "Program.cs"
    generated = path.read_text(encoding="utf8")
    source = generated[: generated.index("\nstatic BigInteger[] Read(")]
    original = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    prefix = original[
        original.index("        int s = 1;") : original.index(
            "        List<BigInteger[]> rows;"
        )
    ]
    prefix = seeds.replace_once(
        prefix,
        "        BigInteger[][] jPowers",
        "        Observe.TrackBasis=true;\n        BigInteger[][] jPowers",
    )
    source = seeds.replace_once(
        source,
        "residual[k + shift] = ring.Reduce(residual[k + shift] - value * jPowers[degree][k]);",
        '{ BigInteger before=residual[k+shift], basis=jPowers[degree][k]; residual[k+shift]=ring.Reduce(before-value*basis); Observe.Add("write",i,degree,shift,k,value,basis,before,before-value*basis,residual[k+shift]); }',
    )
    source = seeds.replace_once(
        source,
        "residual.Any(value => !value.IsZero)",
        "residual.Select((value,index)=>(value,index)).Any(cell=>Observe.Nonzero(cell.index,cell.value))",
    )
    power = method(source, "        internal BigInteger[] Power(")
    observed = power.replace(
        "{",
        '{ if(Observe.TrackBasis) Observe.Add("basis_power",exponent,precision);',
        1,
    )
    observed = seeds.replace_once(
        observed,
        "while (exponent != 0)\n            {",
        'while (exponent != 0)\n            { if(Observe.TrackBasis) Observe.Add("basis_round",exponent);',
    )
    source = seeds.replace_once(source, power, observed)
    bridge = (
        """
internal static string[] Text(BigInteger[] values)=>values.Select(x=>x.ToString()).ToArray();
static List<BigInteger[]> Core(SeriesRing ring,int ell,int verificationTerms,NewtonOrder newtonOrder) {
"""
        + prefix
        + """
  Observe.TrackBasis=false;
  Observe.Prepared=new{s,v,precision,weights,sums=sums.Select(Text).ToArray(),basis=jPowers.Select(Text).ToArray()};
  if(newtonOrder==NewtonOrder.Polynomial) {
    var powerSums=ExtractJRows(ring,sums,weights,jPowers,precision);
    return Polynomial(ring,sums,powerSums,weights,precision,ell);
  }
  var rows=Series(ring,sums,sums,weights,precision,ell);
  return ExtractJRows(ring,rows,weights,jPowers,precision);
}
internal static object Run(JsonElement request) {
  Observe.Reset();
  int ell=request.GetProperty("ell").GetInt32(), verification=request.GetProperty("verification").GetInt32();
  BigInteger? modulus=request.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(request.GetProperty("modulus").GetString()!);
  var order=request.GetProperty("route").GetString()=="polynomial"?NewtonOrder.Polynomial:NewtonOrder.Series;
  try {
    var rows=Core(new SeriesRing(modulus),ell,verification,order);
    return new{data=new{rows=rows.Select(Text).ToArray(),rejected=false},prepared=Observe.Prepared,phase=(string?)null,site=(int[]?)null,events=Observe.Events.ToArray()};
  } catch(Exception ex) when(ex is ArithmeticException or ArgumentException) {
    return new{data=new{rows=(string[][]?)null,rejected=true},prepared=Observe.Prepared,phase=Observe.Phase,site=new[]{Observe.Stage,Observe.Cell},events=Observe.Events.ToArray()};
  }
}
}
static class Observe {
  internal static readonly List<object> Events=new();
  internal static object? Prepared;
  internal static bool TrackBasis;
  internal static string Phase="prepare";
  internal static int Stage=-1,Cell=-1;
  internal static void Reset(){Events.Clear();Prepared=null;TrackBasis=false;Phase="prepare";Stage=Cell=-1;}
  internal static void Add(string kind,params BigInteger[] values) {
    if(kind=="stage"){Phase="newton";Stage=(int)values[0];Cell=-1;}
    if(kind=="divide"){Phase="newton";Stage=(int)values[0];Cell++;}
    if(kind=="write"&&values.Length==9){Phase="extraction";Stage=(int)values[0];}
    if(kind=="scan"){Phase="extraction";Cell=(int)values[0];}
    Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});
  }
  internal static bool Nonzero(int index,BigInteger value){Add("scan",index,value);return !value.IsZero;}
}
static class Program {
  static void Main(string[] args){
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var request in document.RootElement.EnumerateArray()) replies.Add(EtaModular.Run(request));
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    )
    path.write_text(source + bridge, encoding="utf8", newline="\n")
    return project, config


class Observations(list):
    def __init__(self):
        super().__init__()
        self.track_basis, self.phase, self.stage, self.cell = False, "prepare", -1, -1

    def append(self, item):
        kind, values = item["kind"], item["values"]
        if kind in {"power", "round"}:
            if not self.track_basis:
                return
            item = dict(kind="basis_" + kind, values=values)
        if kind == "stage":
            self.phase, self.stage, self.cell = "newton", int(values[0]), -1
        if kind == "divide":
            self.phase, self.stage, self.cell = "newton", int(values[0]), self.cell + 1
        if kind == "write" and len(values) == 9:
            self.phase, self.stage = "extraction", int(values[0])
        if kind == "scan":
            self.phase, self.cell = "extraction", int(values[0])
        super().append(item)


def python_core(request):
    events = Observations()
    BaseRing, extract = kernels.python_functions(events)

    class Ring(BaseRing):
        def divide(self, value, divisor):
            events.append(newton.event("divide", divisor, value))
            answer = super().divide(value, divisor)
            events.append(newton.event("answer", divisor, answer))
            return answer

    tree = ast.parse(inspect.getsource(eta_modular.eta_modular_relation))
    function = tree.body[0]
    index = next(
        i
        for i, n in enumerate(function.body)
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.Compare)
        and isinstance(n.test.ops[0], ast.Eq)
        and isinstance(n.test.left, ast.Name)
        and n.test.left.id == "newton_order"
    )
    body = []
    for node in copy.deepcopy(function.body[:index]):
        if (
            isinstance(node, ast.For)
            and isinstance(node.target, ast.Name)
            and node.target.id == "divisor"
        ):
            continue
        basis = (
            isinstance(node, ast.Assign)
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "j_powers"
        )
        if basis:
            body += ast.parse("track(True)").body
        body.append(node)
        if basis:
            body += ast.parse("track(False)").body
    body += ast.parse("return s,v,precision,weights,sums,j_powers").body
    function.name, function.body, function.returns = "prepare_core", body, None
    namespace = dict(
        eta_modular.__dict__,
        _SeriesRing=Ring,
        track=lambda value: setattr(events, "track_basis", value),
    )
    exec(
        compile(
            ast.fix_missing_locations(tree), "<literal eta core preparation>", "exec"
        ),
        namespace,
    )
    m = None if request["modulus"] is None else int(request["modulus"])
    route, ell = request["route"], request["ell"]
    s, v, p, weights, sums, basis = namespace["prepare_core"](
        ell, modulus=m, verification_terms=request["verification"], newton_order=route
    )
    prepared = dict(
        s=s,
        v=v,
        precision=p,
        weights=weights,
        sums=[list(map(str, row)) for row in sums],
        basis=[list(map(str, row)) for row in basis],
    )
    ring = Ring(m)
    forward, _ = newton.python_function(route, events)
    try:
        if route == "polynomial":
            power_sums = extract(ring, sums, weights, basis, p)
            rows = forward(ring, sums, power_sums, weights, p, ell)
        else:
            rows = extract(
                ring, forward(ring, sums, sums, weights, p, ell), weights, basis, p
            )
        data = dict(rows=[list(map(str, row)) for row in rows], rejected=False)
        phase, site = None, None
    except (ArithmeticError, ValueError):
        data = dict(rows=None, rejected=True)
        phase, site = events.phase, [events.stage, events.cell]
    return dict(
        data=data, prepared=prepared, phase=phase, site=site, events=list(events)
    )


@cache
def preparation(ell, verification, modulus, csharp):
    engine = powers.Model(modulus, csharp)
    data = engine.prepare(ell, verification)
    assert data == powers.reference(ell, verification, modulus)
    return data, engine.stats["generatedWork"], engine.stats["budgetAllowance"]


@cache
def prepared_basis(p, v, modulus, csharp):
    unit, _, jwork, jbudget, _ = seeds.j_model(p, modulus, csharp)
    reference = kernels.reference_basis(p, v, modulus)
    assert list(map(str, unit)) == reference["jUnit"]
    eta = powers.power_height(modulus, p, 1, 24)
    cube = powers.power_height(modulus, p, (240 * p**4 + 1).bit_length(), 3)
    inverse = powers.filled_bits(modulus, eta, p)
    h = cube + inverse + p.bit_length() if modulus is None else modulus.bit_length()
    seed = max(h, 1, 0 if modulus is None else modulus.bit_length())
    engine, events = powers.Model(modulus, csharp), []
    work, budget = jwork + v + 8, jbudget + v + 8
    for d in range(v + 1):
        row, price = engine.power(unit, d, p)
        assert list(map(str, row)) == reference["jPowers"][d]
        controls = charge(d, 1) + charge(d, v + 1) + 4
        allowance = p + 7 + loops.power_budget(modulus, p, d, seed)
        assert price <= allowance
        work += price + controls
        budget += allowance + controls
        events.append(newton.event("basis_power", d, p))
        remaining = d
        while remaining:
            events.append(newton.event("basis_round", remaining))
            remaining >>= 1
    work += charge(v + 1, v + 1) + 1
    budget += charge(v + 1, v + 1) + 1
    assert work <= budget
    return reference["jPowers"], events, work, budget


def original_bounds(ell, data, modulus):
    s, v, p, e = data["s"], data["v"], data["precision"], data["expanded"]
    n = ell + 1
    ih = powers.filled_bits(modulus, 1, e)
    qh = 1 + ih + e.bit_length() if modulus is None else modulus.bit_length()
    uh = powers.power_height(modulus, e, qh, 2 * s)
    rh = powers.filled_bits(modulus, uh, p)
    seed = max(ell.bit_length(), 1, 0 if modulus is None else modulus.bit_length())
    slope = (
        ell.bit_length()
        + uh
        + e.bit_length()
        + rh
        + p.bit_length()
        + 2 * s * (seed + 1)
        + 3
    )
    raw = powers.row_budget(
        modulus,
        ell,
        s,
        v,
        n,
        p,
        powers.sequential_bits(modulus, e, uh, n),
        powers.sequential_bits(modulus, p, rh, n),
    )[1]
    matrix = max(
        (ell + 1).bit_length(), raw if modulus is None else modulus.bit_length()
    )
    coefficient = (
        1 + n * (slope + p.bit_length() + n.bit_length() + 1)
        if modulus is None
        else modulus.bit_length()
    )
    return slope, matrix, coefficient, extraction.basis_bits(p, v, modulus)


def extraction_budget(p, weights, incoming, basis, modulus):
    total = len(weights)
    return (
        3
        + extraction.guard(total, total)
        + 1
        + sum(
            extraction.guard(i, total)
            + extraction.row_budget(p, w, incoming, basis, modulus)
            + extraction.advance(i)
            + 1
            for i, w in enumerate(weights)
        )
    )


def reference_core(request, csharp):
    ell, ver = request["ell"], request["verification"]
    modulus = None if request["modulus"] is None else int(request["modulus"])
    data, prework, prebudget = preparation(ell, ver, modulus, csharp)
    p, v, weights = data["precision"], data["v"], data["weights"]
    basis, events, bwork, bbudget = prepared_basis(p, v, modulus, csharp)
    events = events.copy()
    captured = {n: data[n] for n in ("s", "v", "precision", "weights", "sums")} | dict(
        basis=basis
    )
    slope, matrix, coefficient, bbits = original_bounds(ell, data, modulus)
    ns, es = Counter(), Counter()
    actual, allowance = prework + bwork, prebudget + bbudget + 4
    failure, phase = None, None

    def extract(series, incoming):
        req = dict(
            precision=p,
            weights=weights,
            modulus=request["modulus"],
            series=series,
            basis=basis,
        )
        assert (
            max((abs(int(x)).bit_length() for row in series for x in row), default=0)
            <= incoming
        )
        observed = kernels.extraction_model(req, Counter())
        price = Counter()
        extraction.extraction_cost(req, observed, csharp, price)
        bound = extraction_budget(p, weights, incoming, bbits, modulus)
        assert price["generatedWork"] <= bound
        es.update(price)
        return observed, bound, price["generatedWork"]

    def forward(series, source_slope):
        req = dict(
            route=request["route"],
            precision=p,
            modulus=request["modulus"],
            weights=weights,
            ell=ell,
            v=v,
            sums=series,
        )
        if modulus is None:
            assert all(
                abs(int(x)).bit_length() <= j * source_slope
                for j, row in enumerate(series)
                if j
                for x in row
            )
        observed = newton.model(req, csharp, ns)
        bound, _ = newton.loop_budget(req, source_slope, modulus)
        assert ns["loopGeneratedWork"] <= bound
        return observed, bound, ns["loopGeneratedWork"]

    if request["route"] == "polynomial":
        first, eb, ew = extract(data["sums"], matrix)
        events += first["events"]
        actual += ew
        allowance += eb
        assert not first["data"]["rejected"]
        last, nb, nw = forward(first["data"]["rows"], slope + bbits + 1)
        actual += nw
        allowance += nb
        events += last["events"]
    else:
        last, nb, nw = forward(data["sums"], slope)
        actual += nw
        allowance += nb + extraction_budget(p, weights, coefficient, bbits, modulus)
        events += last["events"]
        if not last["data"]["rejected"]:
            last, _, ew = extract(last["data"]["rows"], coefficient)
            events += last["events"]
            actual += ew
    if last["data"]["rejected"]:
        phase = "newton" if events[-1]["kind"] == "divide" else "extraction"
        if phase == "newton":
            stage = int(events[-1]["values"][0])
            cell = (
                sum(
                    e["kind"] == "divide" and int(e["values"][0]) == stage
                    for e in events
                )
                - 1
            )
        else:
            stage = int(
                next(e for e in reversed(events) if e["kind"] == "write")["values"][0]
            )
            cell = int(events[-1]["values"][0])
        failure = [stage, cell]
        actual += 1
    else:
        actual += 3
    assert actual <= allowance
    stats = dict(
        fullGeneratedWork=actual,
        fullOriginalBudget=allowance,
        basisPreparations=1,
        separateBasisPowers=v + 1,
        basisRounds=sum(d.bit_length() for d in range(v + 1)),
        newtonProducts=ns["products"],
        newtonWrites=ns["writes"],
        divisions=ns["divisions"],
        extractorCalls=es["extractorCalls"],
        extractionWrites=es["writes"],
        checkedResidualCells=es["checkedCells"],
        maximumRawBits=max(ns["maximumRawBits"], es["maximumRawBits"]),
        rejections=int(failure is not None),
        successes=int(failure is None),
    )
    return dict(
        data=last["data"], prepared=captured, phase=phase, site=failure, events=events
    ), stats


def cases():
    return [
        dict(
            ell=ell,
            verification=verification,
            modulus=None if m is None else str(m),
            route=route,
        )
        for ell in (3, 5, 7, 11, 13, 17, 19)
        for verification in (0, 2)
        for m in (None, 101, 121, 4, 9)
        for route in ("series", "polynomial")
    ]


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    work = ROOT / "outputs/research/sea-eta-newton-composition"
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
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    replies = json.loads(outputs.read_text(encoding="utf8"))
    assert len(replies) == len(requests)
    totals = dict(python=Counter(), csharp=Counter())
    replay, paired = sha256(), {}
    for request, cs in zip(requests, replies, strict=True):
        py = python_core(request)
        for host, actual, csharp in (("python", py, False), ("csharp", cs, True)):
            expected, stats = reference_core(request, csharp)
            assert actual == expected, (host, request)
            maximum = max(totals[host]["maximumRawBits"], stats.pop("maximumRawBits"))
            totals[host].update(stats)
            totals[host]["maximumRawBits"] = maximum
        assert py == cs, request
        key = (request["ell"], request["verification"], request["modulus"])
        if key in paired:
            assert paired[key] == py["data"], request
        else:
            paired[key] = py["data"]
        replay.update(
            json.dumps(
                [request, py, cs], sort_keys=True, separators=(",", ":")
            ).encode()
        )
    assert pins == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(requests),
        totals=totals,
        sourceSha256=pins,
        replaySha256=replay.hexdigest(),
        scope=(
            "Both literal complete eta cores on genuine generated inputs: all source/basis snapshots, separate binary basis powers, "
            "Newton products/writes/divisions, extraction writes and every eager retained residual scan. Independent differential-series "
            "and dense j-power references check values; original-parameter component bounds compose to complete core budgets, including "
            "paid preparation and first nonunit rejection. Exact C#/Python and both-order returned arrays agree. The public entry's "
            "denominator prelude is intentionally omitted to exercise core rejection; argument validation, final trimming/reversal, "
            "metadata and complete SEA cost remain separate gates."
        ),
    )
    path = ROOT / "docs/benchmarks/sea-eta-newton-composition-checks.json"
    old = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in old.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(requests)} complete genuine-input eta cores per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
