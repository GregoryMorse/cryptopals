"""Actual eta power/inverse loops: generated costs, states and semantics.

Only mathematical array arithmetic is run. Both literal native classes are
observed; every multiply call, scalar update and unskipped inverse product
is compared. Budgets use original inputs, never observed result heights.
"""

# Retain literal native source observations.
# ruff: noqa: E501
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_sea_series_arithmetic as primitives
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command

MODULES = (
    "SEASeriesPowerSchedule",
    "SEASeriesStreams",
    "SEASeriesPowerWork",
    "SEASeriesPowerSemantics",
    "SEASeriesInverseStep",
    "SEASeriesInverseState",
    "SEASeriesInverseLoop",
    "SEASeriesInverseWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_series_loops.py",)
        + primitives.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def harness(work):
    project, config = primitives.harness(work)
    path = work / "Program.cs"
    source = path.read_text(encoding="utf8")
    multiply = method(source, "        internal BigInteger[] Multiply(")
    observed = multiply.replace("{", "{ Observe.Call(left,right,precision);", 1)
    assert source.count(multiply) == 1
    source = source.replace(multiply, observed)
    needle = "  internal static void Add("
    assert source.count(needle) == 1
    source = source.replace(
        needle,
        '  internal static void Call(BigInteger[] left,BigInteger[] right,int precision)=>Events.Add(new{kind="call",left=left.Select(x=>x.ToString()).ToArray(),right=right.Select(x=>x.ToString()).ToArray(),precision});\n'
        + needle,
    )
    needle = '          "inverse"=>ring.InverseUnit(left,precision),'
    assert source.count(needle) == 1
    source = source.replace(
        needle,
        '          "power"=>ring.Power(left,row.GetProperty("exponent").GetInt32(),precision),\n'
        + needle,
    )
    path.write_text(source, encoding="utf8", newline="\n")
    return project, config


def reduction_budget(modulus, bits):
    return (
        1
        if modulus is None
        else 4 * (2 * (bits + modulus.bit_length() + 2) + 1) ** 2 + 10
    )


def product_budget(modulus, left_bits, right_bits, precision):
    width = left_bits + right_bits + precision.bit_length()
    step = 4 * (2 * width + 1) ** 2 + 12
    return (
        precision * (precision * step + 1)
        + (precision + 1) * (7 * precision + 8)
        + 10
        + precision * (reduction_budget(modulus, width) + 2)
        + 1
        + 4
    )


def control(exponent):
    return 3 * charge(exponent, 2) + exponent.bit_length() + 12


def next_height(modulus, precision, height):
    return max(
        height,
        2 * height + precision.bit_length()
        if modulus is None
        else modulus.bit_length(),
    )


def power_budget(modulus, precision, exponent, bits):
    if not exponent:
        return 1
    first = product_budget(modulus, bits, bits, precision) if exponent % 2 else 0
    half = exponent // 2
    if not half:
        return first + control(exponent) + 1
    return (
        first
        + control(exponent)
        + product_budget(modulus, bits, bits, precision)
        + power_budget(modulus, precision, half, next_height(modulus, precision, bits))
        + 1
    )


def source_product_events(left, right, precision):
    events, raw = [], [0] * precision
    for i, a in enumerate(left[:precision]):
        if a:
            for j, b in enumerate(right[: precision - i]):
                if b:
                    events.append(
                        dict(
                            kind="multiply",
                            values=list(map(str, (raw[i + j], a, b, i, j))),
                        )
                    )
                    raw[i + j] += a * b
    return events


def power_model(left, precision, exponent, modulus, csharp):
    input_bits = max((abs(x).bit_length() for x in left), default=0)
    seed = max(input_bits, 1, 0 if modulus is None else modulus.bit_length())
    expected = []

    def multiply(a, b, height):
        assert all(abs(x).bit_length() <= height for x in a + b)
        expected.append(
            dict(
                kind="call",
                left=list(map(str, a)),
                right=list(map(str, b)),
                precision=precision,
            )
        )
        expected.extend(source_product_events(a, b, precision))
        values, work, _, _, _ = primitives.products_model(
            a, b, precision, modulus, csharp
        )
        assert work <= product_budget(modulus, height, height, precision)
        return values, work

    def run(n, result, base, height):
        if not n:
            return result, 1, (0, 0, 0)
        first_work = 0
        if n % 2:
            result, first_work = multiply(result, base, height)
        half = n // 2
        if not half:
            return result, first_work + control(n) + 1, (1, n % 2, 0)
        base, square_work = multiply(base, base, height)
        result, later_work, counts = run(
            half, result, base, next_height(modulus, precision, height)
        )
        return (
            result,
            first_work + control(n) + square_work + later_work + 1,
            (counts[0] + 1, counts[1] + n % 2, counts[2] + 1),
        )

    values, work, counts = run(exponent, [1] + [0] * (precision - 1), left, seed)
    work += precision + 7
    bound = precision + 7 + power_budget(modulus, precision, exponent, seed)
    assert work <= bound
    assert counts == (
        exponent.bit_length(),
        exponent.bit_count(),
        max(0, exponent.bit_length() - 1),
    )
    limit = (
        seed
        if modulus is not None
        else 2 ** exponent.bit_length() * (seed + precision.bit_length())
    )
    assert all(abs(x).bit_length() <= limit for x in values)
    return values, expected, work, bound, counts


def inverse_model(left, precision, modulus, csharp):
    h = max((abs(x).bit_length() for x in left), default=0)
    guard = 3 + (charge(left[0], 1) + 3 if left else 0)
    guard_bound = (h + 2) ** 2 + 6
    assert guard <= guard_bound
    filled_bits = (h + 1) * precision + 1 if modulus is None else modulus.bit_length()
    width = h + filled_bits + precision.bit_length()
    step_budget = (
        precision * (4 * (2 * width + 1) ** 2 + 12)
        + reduction_budget(modulus, width)
        + width
        + precision
        + 7
    )
    bound = guard_bound + precision + 7 + (precision - 1) * (step_budget + 3) + 1
    if not left or left[0] != 1:
        assert guard + 1 <= bound
        return None, [], guard + 1, bound, 0
    filled, expected, work, products = [1], [], 1, 0
    for n in range(1, precision):
        assert all(abs(value).bit_length() <= filled_bits for value in filled)
        total, dot_work, count = 0, 1, min(n, len(left) - 1)
        for i in range(count):
            a, b = left[i + 1], filled[n - 1 - i]
            expected.append(
                dict(kind="inverse", values=list(map(str, (total, a, b, n, i + 1))))
            )
            dot_work += charge(a, b) + charge(total, a * b) + 6
            total += a * b
            assert abs(total).bit_length() <= width
        value, normalization = primitives.reduce_cost(-total, modulus, csharp)
        step_work = dot_work + abs(total).bit_length() + normalization + len(filled) + 6
        assert step_work <= step_budget
        filled.append(value)
        work += step_work + 3
        products += count
    work += guard + precision + 7
    assert work <= bound
    assert products == sum(min(n, len(left) - 1) for n in range(1, precision))
    for n in range(precision):
        coefficient = sum(
            (left[i] if i < len(left) else 0) * filled[n - i] for i in range(n + 1)
        )
        assert (coefficient if modulus is None else coefficient % modulus) == int(
            n == 0
        )
    return filled, expected, work, bound, products


def cases():
    rows = []
    for modulus in (None, 2, 12, 101, 257, 65537):
        m = None if modulus is None else str(modulus)
        for precision in (1, 3, 7):
            for left in ([], [1, -2, 0, 3], [2**128 + 1, 0, -(2**127), -7]):
                for exponent in (0, 1, 2, 3, 8, 17):
                    rows.append(
                        dict(
                            op="power",
                            left=list(map(str, left)),
                            precision=precision,
                            exponent=exponent,
                            modulus=m,
                        )
                    )
        if modulus is not None:
            for precision in (1, 7):
                for exponent in (31, 32, 33, 255, 256, 257, 65537, 2**31 - 1):
                    rows.append(
                        dict(
                            op="power",
                            left=["1", "1"],
                            precision=precision,
                            exponent=exponent,
                            modulus=m,
                        )
                    )
        for precision in (1, 2, 7, 17):
            for left in (
                [1],
                [1, 0, 0, 0],
                [1, -2, 3, 0, -4],
                [1, 2**128 + 3, -(2**127), 0, 5],
                [],
                [2, 1],
            ):
                rows.append(
                    dict(
                        op="inverse",
                        left=list(map(str, left)),
                        precision=precision,
                        modulus=m,
                    )
                )
    return rows


def binomial_row(n, precision, modulus):
    value, result = 1, []
    for k in range(precision):
        if k:
            value = value * (n - k + 1) // k if k <= n else 0
        result.append(value if modulus is None else value % modulus)
    return result


def repeated_power(left, precision, exponent, modulus):
    result = [1] + [0] * (precision - 1)
    for _ in range(exponent):
        raw = [
            sum(
                result[i] * (left[n - i] if n - i < len(left) else 0)
                for i in range(n + 1)
            )
            for n in range(precision)
        ]
        result = raw if modulus is None else [x % modulus for x in raw]
    return result


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/sea-series-loops"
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
    cls, events, partials = primitives.python_class()
    original_multiply = cls.multiply

    def observed_multiply(self, left, right, precision):
        events.append(
            dict(
                kind="call",
                left=list(map(str, left)),
                right=list(map(str, right)),
                precision=precision,
            )
        )
        return original_multiply(self, left, right, precision)

    cls.multiply = observed_multiply
    totals = {host: Counter() for host in ("python", "csharp")}
    replay = []
    for row, cs in zip(rows, native, strict=True):
        events.clear()
        partials.clear()
        modulus = None if row["modulus"] is None else int(row["modulus"])
        ring, left, precision = (
            cls(modulus),
            list(map(int, row["left"])),
            row["precision"],
        )
        try:
            answer = (
                ring.power(left, row["exponent"], precision)
                if row["op"] == "power"
                else ring.inverse_unit(left, precision)
            )
            py = dict(status="ok", values=list(map(str, answer)), events=events.copy())
        except ValueError:
            py = dict(status="rejected", values=[], events=events.copy())
        assert py == cs
        assert list(map(str, left)) == row["left"]
        for host, reply in (("python", py), ("csharp", cs)):
            if row["op"] == "power":
                expected, trace, price, bound, counts = power_model(
                    left, precision, row["exponent"], modulus, host == "csharp"
                )
                assert (
                    reply["status"] == "ok"
                    and reply["events"] == trace
                    and list(map(int, reply["values"])) == expected
                )
                if row["exponent"] <= 17:
                    assert expected == repeated_power(
                        left, precision, row["exponent"], modulus
                    )
                    totals[host]["repeatedPowerReferences"] += 1
                if left == [1, 1]:
                    assert expected == binomial_row(row["exponent"], precision, modulus)
                    totals[host]["binomialReferences"] += 1
                totals[host].update(
                    powerCalls=1,
                    rounds=counts[0],
                    accumulatorProducts=counts[1],
                    squarings=counts[2],
                    generatedWork=price,
                    budgetAllowance=bound,
                )
            else:
                expected, trace, price, bound, products = inverse_model(
                    left, precision, modulus, host == "csharp"
                )
                assert reply["events"] == trace
                assert reply["status"] == ("rejected" if expected is None else "ok")
                assert list(map(int, reply["values"])) == (
                    [] if expected is None else expected
                )
                totals[host].update(
                    inverseCalls=1,
                    rejectedUnits=int(expected is None),
                    inverseProducts=products,
                    generatedWork=price,
                    budgetAllowance=bound,
                )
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
        scope="Literal eta-series power and inverse loops over integers and prime/composite moduli. All multiply inputs, scalar updates, unconditional inverse products and guard rejections agree. Complete generated work fits budgets depending only on original input heights, precision and exponent. Exact rounds, omitted final squares, zero exponents, clipped inputs and all reached heights are checked. Independent repeated-power, binomial-coefficient and inverse-convolution identities check outputs. Positive precision and nonnegative source int exponents are the native domain. Denominator division, eta extraction and full SEA/controller/asymptotic costs remain open. No protocol, compiler/ABI or probabilistic claim.",
    )
    destination = ROOT / "docs/benchmarks/sea-series-loop-checks.json"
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
    print(f"PASS {len(rows)} series loop calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
