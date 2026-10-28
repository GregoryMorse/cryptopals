"""Literal Newton-loop states and complete input-derived arithmetic budgets.

The original loop bodies and coefficient-ring methods are copied verbatim,
apart from observations. Independent column convolutions and constructed
integral recurrences check the results. This includes generated products,
complete stages and outer controls; actual eta inputs remain a separate gate.
"""

from __future__ import annotations

# Literal C# statements and observation replacements preserve source readability.
# ruff: noqa: E501
import ast
import copy
import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_sea_eta_newton_kernels as kernels
import check_sea_series_arithmetic as arithmetic
import check_sea_series_division as division
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command
from check_sea_eta_newton_kernels import seeds

from Python.Set8 import eta_modular

MODULES = (
    "SEAEtaNewtonSum",
    "SEAEtaNewtonHeights",
    "SEAEtaNewtonDivision",
    "SEAEtaNewtonWrite",
    "SEAEtaNewtonProducts",
)
LOOP_MODULES = (
    "SEAEtaNewtonLayout",
    "SEAEtaNewtonGeneration",
    "SEAEtaNewtonStageBounds",
    "SEAEtaNewtonStage",
    "SEAEtaNewtonLoop",
    "SEAEtaNewtonLoopCounts",
    "SEAEtaNewtonSemantics",
    "SEAEtaNewtonLoopRecovery",
    "SEAEtaNewtonHostAgreement",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_eta_newton_work.py",)
        + kernels.SOURCES
        + division.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES + LOOP_MODULES)
    )
)


def event(kind, *values):
    return dict(kind=kind, values=list(map(str, values)))


def harness(work):
    project, config = arithmetic.harness(work)
    original = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    source = original[: original.index("    internal static Relation Generate(")]
    source = source.replace("namespace Cryptopals.Set8;", "")
    original_divide = method(source, "        internal BigInteger Divide(")
    observed = original_divide.replace("{", '{ Observe.Add("divide",divisor,value);', 1)
    observed = seeds.replace_once(
        observed,
        "return Mod(value * oldS, m);",
        'var answer=Mod(value * oldS,m); Observe.Add("answer",divisor,answer); return answer;',
    )
    observed = seeds.replace_once(
        observed,
        "return quotient;",
        'Observe.Add("answer",divisor,quotient); return quotient;',
    )
    source = seeds.replace_once(source, original_divide, observed)
    polynomial = original[
        original.index("            rows = [new BigInteger[] { 1 }];") : original.index(
            "        else\n        {\n            var one"
        )
    ].rsplit("        }", 1)[0]
    series = original[
        original.index(
            "            var one = new BigInteger[precision];"
        ) : original.index(
            "            rows = ExtractJRows(ring, newton, weights, jPowers, precision);"
        )
    ]
    methods = []
    for name, body, index in (
        ("Polynomial", polynomial, "k"),
        ("Series", series, "k + shift"),
    ):
        total = (
            "var total = new BigInteger[weights[i] + 1];"
            if name == "Polynomial"
            else "var total = new BigInteger[precision];"
        )
        body = seeds.replace_once(
            body, total, total + ' Observe.Add("stage",i,total.Length);'
        )
        product = next(
            line.strip()
            for line in body.splitlines()
            if "BigInteger[] product = ring.Multiply(" in line
        )
        shift = "0" if name == "Polynomial" else "shift"
        body = seeds.replace_once(
            body,
            product,
            product + f' Observe.Add("product",i,j,{shift},product.Length);',
        )
        statement = (
            f"for (int k = 0; k < product.Length; ++k) total[{index}] += product[k];"
        )
        body = seeds.replace_once(
            body,
            statement,
            f"for (int k=0;k<product.Length;++k) {{ BigInteger before=total[{index}]; "
            f'total[{index}]+=product[k]; Observe.Add("write",i,j,{shift},k,before,product[k],total[{index}]); }}',
        )
        if name == "Polynomial":
            body = "List<BigInteger[]> rows;\n" + body + "return rows;\n"
        else:
            body += "return newton;\n"
        methods.append(
            f"static List<BigInteger[]> {name}(SeriesRing ring,List<BigInteger[]> sums,List<BigInteger[]> powerSums,int[] weights,int precision,int ell) {{\n{body}}}\n"
        )
    bridge = """
static BigInteger[] Read(JsonElement values)=>values.EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
internal static object Run(JsonElement request) {
  int precision=request.GetProperty("precision").GetInt32();
  BigInteger? modulus=request.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(request.GetProperty("modulus").GetString()!);
  var ring=new SeriesRing(modulus);
  var sums=request.GetProperty("sums").EnumerateArray().Select(Read).ToList();
  var weights=request.GetProperty("weights").EnumerateArray().Select(x=>x.GetInt32()).ToArray();
  try {
    var rows=request.GetProperty("route").GetString()=="series"?Series(ring,sums,sums,weights,precision,sums.Count-2):Polynomial(ring,sums,sums,weights,precision,sums.Count-2);
    return new{rows=rows.Select(row=>row.Select(x=>x.ToString()).ToArray()).ToArray(),rejected=false};
  } catch(Exception ex) when(ex is ArgumentException or ArithmeticException) {return new{rows=(string[][]?)null,rejected=true};}
}
}
static class Observe {
  internal static readonly List<object> Events=new();
  internal static void Add(string kind,params BigInteger[] values)=>Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});
}
static class Program {
  static void Main(string[] args) {
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var request in document.RootElement.EnumerateArray()) {Observe.Events.Clear(); object data=EtaModular.Run(request); replies.Add(new{data,events=Observe.Events.ToArray()});}
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    (work / "Program.cs").write_text(
        "using System.Text.Json;\n" + source + "\n".join(methods) + bridge,
        encoding="utf8",
        newline="\n",
    )
    return project, config


def python_function(route, events):
    tree = ast.parse(inspect.getsource(eta_modular.eta_modular_relation))
    branch = next(
        node
        for node in tree.body[0].body
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.ops[0], ast.Eq)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "newton_order"
    )
    body = copy.deepcopy(
        branch.body[1:] if route == "polynomial" else branch.orelse[:-1]
    )
    shift, index = ("0", "k") if route == "polynomial" else ("shift", "k+shift")

    class Observe(ast.NodeTransformer):
        def visit_Assign(self, node):
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id in {"total", "product"}:
                call = (
                    'record("stage",i,len(total))'
                    if target.id == "total"
                    else f'record("product",i,j,{shift},len(product))'
                )
                return [node, ast.parse(call).body[0]]
            return node

        def visit_AugAssign(self, node):
            assert isinstance(node.target, ast.Subscript)
            assert isinstance(node.target.value, ast.Name)
            assert node.target.value.id == "total"
            return [
                ast.parse(f"before=total[{index}]").body[0],
                node,
                ast.parse(
                    f'record("write",i,j,{shift},k,before,value,total[{index}])'
                ).body[0],
            ]

    name = "rows" if route == "polynomial" else "newton"
    wrapper = ast.parse(
        "def native(ring,sums,power_sums,weights,precision,ell):\n    pass"
    )
    wrapper.body[0].body = body + [ast.Return(ast.Name(name, ast.Load()))]
    wrapper = ast.fix_missing_locations(Observe().visit(wrapper))
    namespace = dict(record=lambda kind, *v: events.append(event(kind, *v)))
    exec(compile(wrapper, "<literal observed Newton loop>", "exec"), namespace)

    class Ring(eta_modular._SeriesRing):
        def divide(self, value, divisor):
            events.append(event("divide", divisor, value))
            answer = super().divide(value, divisor)
            events.append(event("answer", divisor, answer))
            return answer

    return namespace["native"], Ring


def convolution(left, right, n):
    return sum(
        left[k] * right[n - k]
        for k in range(n + 1)
        if k < len(left) and n - k < len(right)
    )


def fixture(route, stages, v, precision, modulus, wide=False, bad=None):
    ell = max(stages - 1, 1)
    weights = [i * v // ell for i in range(stages + 1)]
    coefficients = [[1] + [0] * (precision - 1) if route == "series" else [1]]
    sums = [[2**199 + stages]]  # This deliberately raw zeroth row is unused.
    for i in range(1, stages + 1):
        length = precision if route == "series" else weights[i] + 1
        row = [
            0
            if (i + n) % 4 == 0
            else (-1) ** (i + n) * (2 ** ((155 if wide else 8) * i + 3 * n) + i + n)
            for n in range(length)
        ]
        source = []
        for n in range(length):
            correction = 0
            for j in range(1, i):
                shift = (
                    weights[i] - weights[j] - weights[i - j] if route == "series" else 0
                )
                if shift <= n:
                    correction += convolution(sums[j], coefficients[i - j], n - shift)
            source.append(-i * row[n] - correction)
        coefficients.append(row)
        sums.append(source)
    if modulus is not None:
        sums[1:] = [[x % modulus for x in row] for row in sums[1:]]
        coefficients = [[x % modulus for x in row] for row in coefficients]
    if bad is not None:
        i, n = bad
        sums[i][n] += 1
    return dict(
        route=route,
        ell=ell,
        v=v,
        precision=precision,
        modulus=None if modulus is None else str(modulus),
        weights=weights,
        sums=[list(map(str, row)) for row in sums],
    ), coefficients if bad is None else None


def cases():
    result = []
    for route in ("series", "polynomial"):
        for stages in (3, 5, 8):
            for v in (0, 1, 3):
                precision = (stages * v // (stages - 1)) + 3
                for modulus in (None, 101, 121, 4, 9):
                    result.append(fixture(route, stages, v, precision, modulus))
                length = precision if route == "series" else 2 * v // (stages - 1) + 1
                for n in sorted({0, length // 2, length - 1}):
                    result.append(
                        fixture(route, stages, v, precision, None, bad=(2, n))
                    )
        result.append(fixture(route, 5, 3, 12, None, wide=True))
        result.append(fixture(route, 0, 0, 2, None))
    return result


def size(value):
    return abs(value).bit_length()


def multiplication_budget(left_bits, right_bits, precision, modulus):
    """SEASeriesMultiplyWork.budget, from input envelopes rather than results."""
    width = left_bits + right_bits + precision.bit_length()
    dot_step = 4 * (2 * width + 1) ** 2 + 12
    controls = (precision + 1) * (7 * precision + 8) + 10
    reduction = (
        1
        if modulus is None
        else 4 * (2 * (width + modulus.bit_length() + 2) + 1) ** 2 + 10
    )
    return (
        precision * (precision * dot_step + 1)
        + controls
        + precision * (reduction + 2)
        + 5
    )


def loop_budget(request, source_bits, modulus):
    """The recursive full-loop allowance, evaluated before any stage runs."""
    nstages, p = len(request["sums"]) - 1, request["precision"]
    weights, route = request["weights"], request["route"]
    ell, v = request["ell"], request["v"]
    assert ell > 0 and p >= 2
    assert weights == [i * v // ell for i in range(nstages + 1)]
    assert all(w + 1 <= p for w in weights)
    index_bits = (ell + v + p + nstages + 1).bit_length() + 1
    quadratic = (2 * index_bits + 1) ** 2
    slope = source_bits + p.bit_length() + nstages.bit_length() + 1
    stages = []
    for i in range(1, nstages + 1):
        length = p if route == "series" else weights[i] + 1
        total_bits = i * slope if modulus is None else size(modulus) + size(nstages)
        preparation, cells = quadratic + 1, 0
        for j in range(1, i + 1):
            shift = weights[i] - weights[j] - weights[i - j] if route == "series" else 0
            retained = length - shift
            left = j * source_bits if modulus is None else size(modulus)
            right = 1 + (i - j) * slope if modulus is None else size(modulus)
            preparation += multiplication_budget(left, right, retained, modulus)
            preparation += 5 * quadratic + 18
            cells += retained
        cell_controls = 3 * (2 * (size(length) + 1) + 1) ** 2 + 8
        cell_step = (2 * total_bits + 1) ** 2 + 6
        accumulation = (
            cells * (cell_step + cell_controls)
            + i * ((2 * (size(length) + 1) + 1) ** 2 + 9)
            + 1
            + 2 * length
            + 4
        )
        divided = (
            length
            * (
                total_bits
                + 1
                + division.division_budget(modulus, total_bits, size(nstages))
                + length
                + (2 * (size(length) + 1) + 1) ** 2
                + 6
            )
            + 1
            + 2 * length
            + 4
        )
        stages.append(preparation + accumulation + 2 * quadratic + 12 + divided)
    initial = 2 * (p if route == "series" else 1) + 8
    budget = initial + quadratic + 1
    budget += sum(
        quadratic + 4 + stage + nstages + 1 + quadratic + 6 for stage in stages
    )
    return budget, stages


def model(request, csharp, stats):
    modulus = request["modulus"]
    modulus = None if modulus is None else int(modulus)
    sums = [list(map(int, row)) for row in request["sums"]]
    nstages, p = len(sums) - 1, request["precision"]
    weights, route = request["weights"], request["route"]
    source_bits = max(
        ((size(x) + j - 1) // j for j, row in enumerate(sums[1:], 1) for x in row),
        default=0,
    )
    slope = source_bits + p.bit_length() + nstages.bit_length() + 1
    rows = [[1] + [0] * (p - 1) if route == "series" else [1]]
    full_allowance, stage_allowances = loop_budget(request, source_bits, modulus)
    full_work = 2 * len(rows[0]) + 8
    product_count, checked_count = 0, 0

    def finish(stage, cell=None):
        nonlocal full_work
        if cell is None:
            full_work += charge(nstages + 1, nstages) + 1
            assert len(rows) == nstages + 1
        else:
            full_work += 1
        attempted = nstages if cell is None else stage
        assert 2 * product_count == attempted * (attempted + 1)
        widths = [
            p if route == "series" else weights[i] + 1 for i in range(1, attempted + 1)
        ]
        assert checked_count == (
            sum(widths) if cell is None else sum(widths[:-1]) + cell + 1
        )
        assert full_work <= full_allowance
        stats.update(loopGeneratedWork=full_work, loopBudgetAllowance=full_allowance)

    events = []
    for i in range(1, nstages + 1):
        length = p if route == "series" else weights[i] + 1
        total = [0] * length
        events.append(event("stage", i, length))
        stats["stages"] += 1
        total_bits = (
            i * slope
            if modulus is None
            else modulus.bit_length() + nstages.bit_length()
        )
        product_bits = (
            i * slope - nstages.bit_length()
            if modulus is None
            else modulus.bit_length()
        )
        control = 3 * (2 * (length.bit_length() + 1) + 1) ** 2 + 8
        final = (2 * (length.bit_length() + 1) + 1) ** 2 + 1
        step = (2 * total_bits + 1) ** 2 + 6
        work, written = 1 + 2 * length + 4, 0
        preparation_work = charge(i + 1, i) + 1
        for j in range(1, i + 1):
            shift = weights[i] - weights[j] - weights[i - j] if route == "series" else 0
            assert shift in (0, 1)
            retained = length - shift
            product = [convolution(sums[j], rows[i - j], n) for n in range(retained)]
            if modulus is not None:
                product = [x % modulus for x in product]
            multiplied, product_work, _, _, _ = arithmetic.products_model(
                sums[j], rows[i - j], retained, modulus, csharp
            )
            assert multiplied == product
            preparation_work += (
                product_work + charge(j, i) + charge(j, 1) + charge(i, j) + 10
            )
            if route == "series":
                preparation_work += (
                    charge(weights[i], weights[j])
                    + charge(weights[i] - weights[j], weights[i - j])
                    + 8
                )
            product_count += 1
            assert all(size(x) <= product_bits for x in product)
            events.append(event("product", i, j, shift, retained))
            stats["products"] += 1
            stats["carryOneProducts"] += shift
            for k, value in enumerate(product):
                before = total[k + shift]
                total[k + shift] += value
                events.append(
                    event("write", i, j, shift, k, before, value, total[k + shift])
                )
                assert (
                    size(before) <= total_bits and size(total[k + shift]) <= total_bits
                )
                stats["maximumRawBits"] = max(
                    stats["maximumRawBits"], size(total[k + shift])
                )
                stats["zeroAdditions"] += int(value == 0)
                work += (
                    charge(before, value)
                    + 6
                    + charge(k, shift)
                    + charge(k, 1)
                    + charge(k, retained)
                    + 8
                )
                written += 1
            work += charge(retained, retained) + 1 + 8
        allowance = written * (step + control) + i * (final + 8) + 1 + 2 * length + 4
        assert work <= allowance
        stats.update(writes=written, generatedWork=work, budgetAllowance=allowance)
        setup_work = charge(i, 1) + 8
        if route == "polynomial":
            setup_work += charge(weights[i], 1) + 4
        stage_work = work + preparation_work + setup_work
        divided, work = [], 1 + 2 * length + 4
        cell_budget = (
            total_bits
            + 1
            + division.division_budget(modulus, total_bits, nstages.bit_length())
            + length
            + (2 * (length.bit_length() + 1) + 1) ** 2
            + 6
        )
        for k, value in enumerate(total):
            events.append(event("divide", i, -value))
            answer, _, price, _ = division.model_divide(-value, i, modulus, csharp)
            work += size(value) + 1 + price + length + charge(k, 1) + 6
            stats["divisions"] += 1
            checked_count += 1
            if answer is None:
                assert work <= length * cell_budget + 1 + 2 * length + 4
                stats.update(
                    rejections=1,
                    generatedWork=work,
                    budgetAllowance=length * cell_budget + 1 + 2 * length + 4,
                )
                assert stage_work + work <= stage_allowances[i - 1]
                full_work += charge(i, nstages) + 4 + stage_work + work
                finish(i, k)
                return dict(data=dict(rows=None, rejected=True), events=events)
            assert size(answer) <= (
                1 + i * slope if modulus is None else modulus.bit_length()
            )
            divided.append(answer)
            events.append(event("answer", i, answer))
        assert work <= length * cell_budget + 1 + 2 * length + 4
        stats.update(
            generatedWork=work,
            budgetAllowance=length * cell_budget + 1 + 2 * length + 4,
        )
        assert stage_work + work <= stage_allowances[i - 1]
        full_work += charge(i, nstages) + 4 + stage_work + work
        full_work += nstages + 1 + charge(i, 1) + 6
        rows.append(divided)
    finish(nstages)
    return dict(
        data=dict(rows=[list(map(str, row)) for row in rows], rejected=False),
        events=events,
    )


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    work = ROOT / "outputs/research/sea-eta-newton-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    fixtures = cases()
    requests = [request for request, _ in fixtures]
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
    replay = sha256()
    for (request, known), cs in zip(fixtures, replies, strict=True):
        events = []
        native, Ring = python_function(request["route"], events)
        modulus = None if request["modulus"] is None else int(request["modulus"])
        sums = [list(map(int, row)) for row in request["sums"]]
        try:
            rows = native(
                Ring(modulus),
                sums,
                sums,
                request["weights"],
                request["precision"],
                len(sums) - 2,
            )
            data = dict(rows=[list(map(str, row)) for row in rows], rejected=False)
            if known is not None:
                assert rows == known
        except (ArithmeticError, ValueError):
            data = dict(rows=None, rejected=True)
        py = dict(data=data, events=events)
        assert py == model(request, False, totals["python"]), request
        assert cs == model(request, True, totals["csharp"]), request
        assert py == cs, request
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
            "Literal retained/polynomial Newton bodies and coefficient-ring "
            "methods; every ordered product/write/division and original-input "
            "kernel budget, including zero additions, floor carries, first "
            "inexact/nonunit rejection and unvisited later cells/stages. "
            "Independent column convolutions and constructed integral "
            "recurrences check results; composite moduli included. This "
            "validates complete generated-product, accumulation/division, "
            "stage/outer controls, exact triangular product counts and "
            "first-failure division prefixes against the Lean cost model. "
            "Actual eta-input composition, whole generator and SEA cost "
            "remain separate obligations."
        ),
    )
    path = ROOT / "docs/benchmarks/sea-eta-newton-work-checks.json"
    old = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in old.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(requests)} literal Newton calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
