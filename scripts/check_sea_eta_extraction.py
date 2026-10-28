"""Complete literal C#/Python extraction states and original-input costs.

Separate basis requests check the actual prepared operands against independent
repeated products. Extractor requests price every processed degree, scan and
row, including the first rejected cell and all earlier successful rows.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_sea_eta_newton_kernels as kernels
import check_sea_eta_power_sums as powers
import check_sea_series_arithmetic as arithmetic
import check_sea_series_loops as loops
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge
from check_schoof_newton_cache_work import command

from Python.Set8 import eta_modular

MODULES = (
    "SEAEtaResidualScan",
    "SEAEtaExtractionLoop",
    "SEAEtaExtractionBounds",
    "SEAEtaExtractionSemantics",
    "SEAEtaExtractionBasis",
    "SEAEtaExtractionRowWork",
    "SEAEtaExtractionRowCorrectness",
    "SEAEtaExtractionRows",
    "SEAEtaExtractionPrepared",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_eta_extraction.py",)
        + kernels.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def size(value):
    return abs(value).bit_length()


def basis_bits(p, degree, modulus):
    eta = powers.power_height(modulus, p, 1, 24)
    cube = powers.power_height(modulus, p, (240 * p**4 + 1).bit_length(), 3)
    inverse = powers.filled_bits(modulus, eta, p)
    raw = cube + inverse + p.bit_length()
    output = raw if modulus is None else modulus.bit_length()
    seed = max(output, 1, 0 if modulus is None else modulus.bit_length())
    return max(seed, 2 * degree * (seed + p.bit_length())) if modulus is None else seed


def reached_bits(modulus, incoming, basis, completed):
    return (
        incoming + completed * (basis + 1)
        if modulus is None
        else max(incoming, modulus.bit_length())
    )


def cell_controls(p, shift, k):
    return (
        2 * charge(k, shift)
        + charge(k, 1)
        + charge(k, p - shift)
        + charge(p, shift)
        + 8
    )


def kernel_final(p, shift):
    return charge(p, shift) + charge(p - shift, p - shift) + 1


def degree_controls(weight, shift):
    degree = weight - shift
    return charge(degree, 0) + charge(weight, degree) + charge(degree, 1) + 9


def kernel_budget(p, shift, incoming, basis, modulus):
    width = incoming + basis + 1
    arithmetic = (
        2 * (2 * width + 1) ** 2
        + loops.reduction_budget(modulus, width)
        + 3 * width
        + 9
    )
    return (
        (p - shift) * arithmetic
        + sum(cell_controls(p, shift, k) for k in range(p - shift))
        + kernel_final(p, shift)
    )


def row_budget(p, weight, incoming, basis, modulus):
    setup = 2 * p + weight + 1 + p * incoming + charge(weight, 1) + 8
    core = sum(
        kernel_budget(
            p, shift, reached_bits(modulus, incoming, basis, shift), basis, modulus
        )
        + degree_controls(weight, shift)
        + reached_bits(modulus, incoming, basis, shift)
        + 3
        for shift in range(weight + 1)
    )
    final = reached_bits(modulus, incoming, basis, weight + 1)
    scan = p * ((2 * final + 1) ** 2 + final + 5) + 1
    return setup + core + charge(-1, 0) + 1 + scan + 1


def guard(index, total):
    return charge(index, total) + size(index) + 5


def advance(index):
    return charge(index, 1) + index + 1 + 3


def extraction_cost(request, observed, csharp, stats):
    p, modulus = request["precision"], request["modulus"]
    modulus = None if modulus is None else int(modulus)
    basis = [list(map(int, row)) for row in request["basis"]]
    originals = [list(map(int, row)) for row in request["series"]]
    weights = request["weights"]
    assert len(originals) == len(weights) and all(len(row) == p for row in originals)
    assert all(0 <= w < p and w < len(basis) for w in weights)
    assert all(len(row) == p and row[0] == 1 for row in basis)
    incoming = max((size(x) for row in originals for x in row), default=0)
    bbits = basis_bits(p, len(basis) - 1, modulus)
    assert all(size(x) <= bbits for row in basis for x in row)
    total = len(originals)
    allowance = (
        3
        + guard(total, total)
        + 1
        + sum(
            guard(i, total)
            + row_budget(p, w, incoming, bbits, modulus)
            + advance(i)
            + 1
            for i, w in enumerate(weights)
        )
    )
    events = iter(observed["events"])
    generated, global_checked, output = 3, 0, []
    failure = None
    for i, (weight, original) in enumerate(zip(weights, originals, strict=True)):
        residual, row = original.copy(), [0] * (weight + 1)
        row_price = (
            2 * p + weight + 1 + sum(map(size, original)) + charge(weight, 1) + 8
        )
        updates = 0
        for shift in range(weight + 1):
            degree = weight - shift
            pivot = residual[shift]
            row[degree] = pivot
            height = reached_bits(modulus, incoming, bbits, shift)
            assert all(size(x) <= height for x in residual)
            kernel_price = 0
            for k in range(p - shift):
                target, b = shift + k, basis[degree][k]
                before, raw = residual[target], residual[target] - pivot * b
                normalized, price = arithmetic.reduce_cost(raw, modulus, csharp)
                assert next(events) == kernels.event(
                    "write", i, degree, shift, k, pivot, b, before, raw, normalized
                )
                assert (
                    size(pivot * b) <= height + bbits
                    and size(raw) <= height + bbits + 1
                )
                kernel_price += (
                    charge(pivot, b)
                    + charge(before, pivot * b)
                    + price
                    + size(pivot)
                    + size(b)
                    + size(before)
                    + cell_controls(p, shift, k)
                    + 9
                )
                residual[target] = normalized
                updates += 1
                stats["writes"] += 1
                stats["maximumRawBits"] = max(stats["maximumRawBits"], size(raw))
            kernel_price += kernel_final(p, shift)
            assert kernel_price <= kernel_budget(p, shift, height, bbits, modulus)
            row_price += kernel_price + degree_controls(weight, shift) + size(pivot) + 3
            assert residual[: shift + 1] == [0] * (shift + 1)
            assert all(
                size(x) <= reached_bits(modulus, incoming, bbits, shift + 1)
                for x in residual
            )
            if modulus is not None:
                assert all(0 <= x < modulus for x in residual)
                if shift:
                    assert 0 <= pivot < modulus
            else:
                assert all(
                    size(x) <= incoming + (shift + 1) * (bbits + 1) for x in residual
                )
        assert row[weight] == original[0]
        assert 2 * updates + (weight + 1) * weight == 2 * (weight + 1) * p
        row_price += charge(-1, 0) + 1
        checked, scan_price, bad = 0, 0, None
        for n, value in enumerate(residual):
            assert next(events) == kernels.event("scan", n, value)
            scan_price += charge(value, 0) + size(value) + 5
            checked += 1
            if value:
                bad = n
                assert weight < n
                break
        if bad is None:
            scan_price += 1
        row_price += scan_price + 1
        assert row_price <= row_budget(p, weight, incoming, bbits, modulus)
        generated += guard(i, total) + row_price
        global_checked += checked
        stats["processedRows"] += 1
        stats["checkedCells"] += checked
        if bad is not None:
            generated += 1
            failure = (i, bad)
            assert global_checked == i * p + bad + 1
            stats["rejections"] += 1
            stats["unvisitedRows"] += total - i - 1
            break
        generated += advance(i)
        output.append(list(map(str, row)))
    else:
        generated += guard(total, total) + 1
        assert global_checked == total * p
    assert next(events, None) is None
    assert observed["data"] == dict(
        rows=None if failure else output, rejected=failure is not None
    )
    assert generated <= allowance
    stats["generatedWork"] += generated
    stats["budgetAllowance"] += allowance
    stats["extractorCalls"] += 1


def cases():
    result = [row for row in kernels.cases() if row["op"] == "extract"]

    def add(p, degree, modulus, rows, weights):
        result.append(
            dict(
                op="extract",
                precision=p,
                modulus=None if modulus is None else str(modulus),
                basis=kernels.reference_basis(p, degree, modulus)["jPowers"],
                series=[[str(x) for x in row] for row in rows],
                weights=weights,
            )
        )

    for p in (1, 5):
        for modulus in (None, 4, 9, 101):
            add(p, 0, modulus, [], [])
    for p in (1, 2, 6, 12):
        for modulus in (None, 4, 9, 101):
            dense = [(-1) ** n * (2 ** (80 + 3 * n) + 17 * n + 3) for n in range(p)]
            add(p, p - 1, modulus, [dense, [0] * p], [p - 1, p - 1])
    for modulus in (4, 9, 101):
        p, weight = 6, 2
        basis = [
            list(map(int, row))
            for row in kernels.reference_basis(p, weight, modulus)["jPowers"]
        ]
        coefficients = [modulus * 2**96 + 17, -modulus * 2**80 + 9, modulus * 2**72 + 5]
        raw = [
            sum(
                coefficients[d] * basis[d][n - (weight - d)]
                for d in range(weight + 1)
                if weight - d <= n
            )
            for n in range(p)
        ]
        add(p, weight, modulus, [raw], [weight])
    for modulus in (None, 4, 9, 101):
        for bad in range(3):
            rows = [[17 + i] + [0] * 5 for i in range(3)]
            rows[bad][1] = 1
            for i in range(bad + 1, 3):
                rows[i] = [2**500 + n + i for n in range(6)]
            add(6, 2, modulus, rows, [0, 0, 0])
    keys = {(r["precision"], len(r["basis"]) - 1, r["modulus"]) for r in result}
    prepared = [
        dict(op="basis", precision=p, degree=d, modulus=m)
        for p, d, m in sorted(
            keys, key=lambda k: (k[0], k[1], -1 if k[2] is None else int(k[2]))
        )
    ]
    return prepared + result


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/sea-eta-extraction"
    work.mkdir(parents=True, exist_ok=True)
    project, config = kernels.harness(work)
    requests = cases()
    inputs, outputs = work / "cases.json", work / "replies.json"
    inputs.write_text(json.dumps(requests), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    native = json.loads(outputs.read_text(encoding="utf8"))
    events, replay = [], sha256()
    Ring, extract = kernels.python_functions(events)
    totals = {host: Counter() for host in ("python", "csharp")}
    for request, cs in zip(requests, native, strict=True):
        events.clear()
        p, m = request["precision"], request["modulus"]
        m = None if m is None else int(m)
        ring = Ring(m)
        if request["op"] == "basis":
            unit = eta_modular._j_unit(ring, p)
            events.clear()
            rows = [ring.power(unit, d, p) for d in range(request["degree"] + 1)]
            data = dict(
                jUnit=list(map(str, unit)),
                jPowers=[list(map(str, row)) for row in rows],
            )
            assert data == kernels.reference_basis(p, request["degree"], m)
            assert [
                int(e["values"][0]) for e in events if e["kind"] == "power"
            ] == list(range(request["degree"] + 1))
            assert sum(e["kind"] == "round" for e in events) == sum(
                d.bit_length() for d in range(request["degree"] + 1)
            )
            assert all(
                size(x) <= basis_bits(p, request["degree"], m)
                for row in rows
                for x in row
            )
            py = dict(data=data, events=events.copy())
            for stats in totals.values():
                stats["basisCalls"] += 1
                stats["separatePowers"] += len(rows)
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
            py = dict(data=data, events=events.copy())
            assert py == kernels.extraction_model(request, Counter())
            extraction_cost(request, py, False, totals["python"])
            extraction_cost(request, cs, True, totals["csharp"])
        assert py == cs, (request, "literal host states differ")
        replay.update(
            json.dumps(
                [request, py, cs], sort_keys=True, separators=(",", ":")
            ).encode()
        )
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES
    }
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(requests),
        totals=totals,
        sourceSha256=pins,
        replaySha256=replay.hexdigest(),
        scope=(
            "Complete literal helper extraction: every degree/write, "
            "original-input residual heights, raw saved highest coefficient, "
            "later modular pivots, eager residual scans, first rejected "
            "row/cell, all prior work and untouched later rows. Full generated "
            "helper costs satisfy original-input budgets. Separate native "
            "basis requests check the computed operands against independent "
            "integer repeated products. The accompanying Lean modules compose "
            "one preparation with the complete extractor. This is finite-series "
            "extraction, not global modularity, both Newton routes or full "
            "eta/SEA controller costs."
        ),
    )
    path = ROOT / "docs/benchmarks/sea-eta-extraction-checks.json"
    previous = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(requests)} literal calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
