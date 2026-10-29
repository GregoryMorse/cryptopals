"""Validate the bounded manual root route and its mathematical work model."""

from __future__ import annotations

import argparse
import json
import random
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import check_sea_target_programs as build
from _common import ROOT, entrypoint
from check_sea_elkies_partials import block

from Python.Set8 import prime_field
from Python.Set8.number_theory import pow_mod_manual

WORK = ROOT / "outputs/research/sea-modular-roots"
MODULES = (
    "SEATonelliHalvingWork",
    "SEAModularRootPowerWork",
    "SEATonelliSearchWork",
    "SEATonelliNonresidueWork",
    "SEATonelliUpdateWork",
    "SEATonelliOuterWork",
    "SEAModularRootEntryWork",
    "SEAModularRootCorrespondence",
    "SEATonelliIntegerBridgeWork",
)


def charge(left, right):
    return (abs(left).bit_length() + abs(right).bit_length() + 1) ** 2


def normalization(csharp, p, value):
    if not csharp:
        return charge(value, p) + 2
    remainder = value % p
    if value < 0 and remainder:
        remainder -= p
    return (
        charge(value, p)
        + charge(remainder, 0)
        + (charge(remainder, p) if remainder < 0 else 0)
        + 5
    )


def multiply_cost(p, left, right):
    return charge(left, right) + charge(left * right, p) + 4


def budgets(p, limit, input_bits):
    b = p.bit_length()
    unit = (2 * b + 1) ** 2
    product = unit + (3 * b + 1) ** 2 + 4

    def normalize(n):
        return 3 * (2 * (n + b + 1) + 1) ** 2 + 5

    bit = (b + 1) ** 2 + (b + 3) ** 2 + (b + 2) ** 2 + b + 6
    power = (
        b * (2 * product + bit)
        + 1
        + (b + 1) ** 2
        + (b + 1) ** 2
        + (b + 2) ** 2
        + normalize(b)
        + 10
    )
    legendre = power + 8 * unit + 12
    search_row = 2 * unit + 3 + product + unit + 2
    triple = unit + (3 * b + 1) ** 2 + (4 * b + 1) ** 2 + 4
    update = 4 * unit + 6 + power + 2 * product + triple
    outer_row = unit + 2 + (b + 1) * search_row + unit + 3 + update
    finish = product + 3 * unit + 6
    halving = (b + 1) * (5 * unit + 6)
    scan = (limit + 1) * (4 * unit + 6) + limit * legendre
    initialize = 3 * unit + 4 + 3 * power
    slow = halving + scan + initialize + (b + 1) * outer_row + finish
    total = (
        normalize(input_bits)
        + 9 * (2 * (b + 1) + 1) ** 2
        + 12
        + legendre
        + power
        + finish
        + slow
    )
    return dict(
        total=total,
        power=power,
        search_row=search_row,
        update=update,
        outer_row=outer_row,
    )


class Model:
    def __init__(self, p, limit, value, csharp):
        self.p, self.limit, self.input, self.csharp = p, limit, value, csharp
        self.b = p.bit_length()
        self.work = self.halvings = self.attempts = self.squarings = self.updates = 0
        self.events = []
        self.limits = budgets(p, limit, abs(value).bit_length())
        self.max_triple_bits = 0

    def power(self, base, exponent):
        original_base, original_exponent = base, exponent
        assert 0 <= base < self.p and exponent.bit_length() <= self.b
        work = (
            charge(exponent, 0)
            + charge(self.p, 0)
            + charge(1, self.p)
            + normalization(self.csharp, self.p, base)
            + 11
        )
        result = 1 % self.p
        while exponent:
            work += (
                charge(exponent, 0)
                + charge(exponent, 2)
                + charge(exponent, 1)
                + exponent.bit_length()
                + 6
            )
            if exponent & 1:
                work += multiply_cost(self.p, result, base)
                result = result * base % self.p
            work += multiply_cost(self.p, base, base)
            base = base * base % self.p
            exponent //= 2
        assert result == pow(original_base, original_exponent, self.p)
        assert work <= self.limits["power"]
        self.work += work
        self.events.append(list(map(str, (original_base, original_exponent, result))))
        return result

    def legendre(self, value):
        p = self.p
        symbol = self.power(value, (p - 1) // 2)
        self.work += (
            charge(p, 3)
            + charge(p, 2)
            + charge(p % 2, 0)
            + charge(p, 1)
            + charge(p - 1, 2)
            + charge(symbol, p - 1)
            + charge(symbol, 0)
            + charge(symbol, 1)
            + 12
        )
        assert symbol in (0, 1, p - 1)
        return -1 if symbol == p - 1 else symbol

    def run(self):
        p, limit = self.p, self.limit
        value = self.input % p
        self.work += normalization(self.csharp, p, self.input)
        self.work += (
            2 * charge(p, 2)
            + charge(limit, 0)
            + charge(value, 0)
            + charge(p, 4)
            + charge(p % 4, 3)
            + charge(p, 1)
            + charge(p + 1, 4)
            + charge((p + 1) // 4, 0)
            + 12
        )
        if p == 2 or value == 0:
            return "root", value
        if self.legendre(value) != 1:
            return "none", None
        if p % 4 == 3:
            root = self.power(value, (p + 1) // 4)
        else:
            odd, exponent = p - 1, 0
            while True:
                self.work += (
                    charge(odd, 0)
                    + 2 * charge(odd, 2)
                    + charge(odd % 2, 0)
                    + charge(exponent, 1)
                    + 6
                )
                if odd % 2:
                    break
                odd //= 2
                exponent += 1
                self.halvings += 1
            assert self.halvings == exponent <= self.b and 0 < odd < p
            candidate, attempted = 2, 0
            while True:
                self.work += (
                    charge(candidate, p)
                    + charge(attempted, limit)
                    + charge(attempted, 1)
                    + charge(candidate, 1)
                    + 6
                )
                if attempted == limit or candidate >= p:
                    return "exhausted", None
                attempted += 1
                self.attempts += 1
                if self.legendre(candidate) == -1:
                    break
                candidate += 1
            self.work += charge(p, 1) + charge(odd, 1) + charge(odd + 1, 2) + 4
            root = self.power(value, (odd + 1) // 2)
            residue = self.power(value, odd)
            factor = self.power(candidate, odd)
            while True:
                start_work = self.work
                assert 0 <= root < p and 0 <= residue < p and 0 <= factor < p
                self.work += charge(residue, 1) + 2
                if residue == 1:
                    break
                index, square = 0, residue
                while True:
                    self.work += charge(index, exponent) + charge(square, 1) + 3
                    if index == exponent or square == 1:
                        break
                    self.work += multiply_cost(p, square, square) + charge(index, 1) + 2
                    square = square * square % p
                    index += 1
                    self.squarings += 1
                self.work += charge(exponent, index) + 3
                assert index < exponent <= self.b
                shift = exponent - index - 1
                self.work += (
                    charge(exponent, index)
                    + charge(exponent - index, 1)
                    + charge(1 << shift, shift)
                    + charge(index, 0)
                    + 6
                )
                adjustment = self.power(factor, 1 << shift)
                self.work += multiply_cost(p, root, adjustment) + multiply_cost(
                    p, adjustment, adjustment
                )
                raw_pair, raw_triple = (
                    residue * adjustment,
                    residue * adjustment * adjustment,
                )
                assert (
                    raw_pair.bit_length() <= 2 * self.b
                    and raw_triple.bit_length() <= 3 * self.b
                )
                self.max_triple_bits = max(
                    self.max_triple_bits, raw_triple.bit_length()
                )
                self.work += (
                    charge(residue, adjustment)
                    + charge(raw_pair, adjustment)
                    + charge(raw_triple, p)
                    + 4
                )
                root = root * adjustment % p
                residue = raw_triple % p
                factor = adjustment * adjustment % p
                exponent = index
                self.updates += 1
                assert self.updates < self.halvings
                assert self.work - start_work <= self.limits["outer_row"]
        self.work += (
            multiply_cost(p, root, root)
            + charge(root * root % p, value)
            + charge(p, root)
            + charge(root, p - root)
            + 6
        )
        assert root * root % p == value
        return "root", min(root, p - root)


def csharp_source():
    number = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    prime = (ROOT / "CSharp/Set8/PrimeField.cs").read_text(encoding="utf8")
    prime = prime.replace("using System.Numerics;", "").replace(
        "namespace Cryptopals.Set8;", ""
    )
    assert prime.count("NumberTheory.PowModManual(") == 6
    prime = prime.replace("NumberTheory.PowModManual(", "Observe.Power(")
    methods = "\n".join(
        block(number, f"public static BigInteger {name}(")
        for name in ("Mod", "PowModManual")
    )
    return (
        (ROOT / "scripts/sea_modular_root_harness.cs.txt")
        .read_text(encoding="utf8")
        .replace("__NUMBER_METHODS__", methods)
        .replace("__PRIME_FIELD__", prime)
    )


def cases():
    rng = random.Random(0x700E111)
    requests = []
    for p in (
        2,
        3,
        5,
        7,
        13,
        17,
        41,
        97,
        257,
        1009,
        65537,
        2**127 - 1,
        2**255 - 19,
        2**256 - 2**32 - 977,
    ):
        values = (
            list(range(p))
            if p <= 97
            else [0, 1, p - 1, *[rng.randrange(p) for _ in range(24)]]
        )
        values += [-(p + 1), p * p + 1, -(2 ** (p.bit_length() + 65) + 7)]
        for value in values:
            for limit in sorted({0, 1, p.bit_length()}):
                requests.append(dict(p=str(p), value=str(value), limit=limit))
    return requests


def pins():
    paths = [f"lean/{module}.lean" for module in MODULES]
    paths += [
        "lean/SEAFieldScalarWork.lean",
        "lean/SEAFieldPowerWork.lean",
        "lean/SchoofBinaryPowerWork.lean",
        "Python/Set8/prime_field.py",
        "Python/Set8/number_theory.py",
        "CSharp/Set8/PrimeField.cs",
        "CSharp/Set8/NumberTheory.cs",
        "scripts/check_sea_modular_roots.py",
        "scripts/sea_modular_root_harness.cs.txt",
        "scripts/check_sea_target_programs.py",
        "scripts/check_sea_elkies_partials.py",
    ]
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--receipt",
        type=Path,
        default=ROOT / "docs/benchmarks/sea-modular-root-checks.json",
    )
    args = parser.parse_args()
    before = pins()
    requests = cases()
    with (
        patch.object(build, "WORK", WORK),
        patch.object(build, "csharp_source", csharp_source),
    ):
        native = build.csharp_schedules(requests)
    totals = dict(
        root=0,
        none=0,
        exhausted=0,
        powers=0,
        halvings=0,
        attempts=0,
        squarings=0,
        updates=0,
    )
    max_triple_bits = 0
    for request, cs in zip(requests, native, strict=True):
        p, value, limit = int(request["p"]), int(request["value"]), request["limit"]
        events = []

        def observed(base, exponent, modulus, events=events):
            result = pow_mod_manual(base, exponent, modulus)
            events.append(list(map(str, (base, exponent, result))))
            return result

        with patch.object(prime_field, "pow_mod_manual", observed):
            try:
                root = prime_field.square_root_manual(value, p, nonresidue_budget=limit)
                status = "none" if root is None else "root"
            except prime_field.SquareRootSearchExhausted:
                root, status = None, "exhausted"
        actual = dict(
            status=status, root=None if root is None else str(root), events=events
        )
        assert cs == actual, (request, cs, actual)
        for csharp in (False, True):
            model = Model(p, limit, value, csharp)
            result = model.run()
            assert result == (status, root), (request, csharp, result, actual)
            assert model.events == events
            assert model.work <= model.limits["total"]
            if not csharp:
                for key in ("halvings", "attempts", "squarings", "updates"):
                    totals[key] += getattr(model, key)
                max_triple_bits = max(max_triple_bits, model.max_triple_bits)
        if status == "root":
            assert 0 <= root < p and root * root % p == value % p
            if p <= 97:
                assert root == min(n for n in range(p) if n * n % p == value % p)
        if status == "none":
            assert pow(value % p, (p - 1) // 2, p) == p - 1
        totals[status] += 1
        totals["powers"] += len(events)
    assert before == pins(), "Sources changed during the native check"
    receipt = dict(
        passed=True,
        pureMathematicsOnly=True,
        sourcesStableDuringRun=True,
        scenarios=len(requests),
        perHost=totals,
        maximumUnreducedTripleBits=max_triple_bits,
        maximumModulusBits=256,
        sourceSha256=before,
        originalInputBudgetChecked=True,
        bothHostModelsChecked=True,
        orderedManualPowerCallsChecked=True,
        numericalRootOutcomesChecked=True,
        fullClassicTargetCostClosed=False,
        scope=(
            "Source-pinned bounded manual roots, exact ordered power calls, "
            "finite work-model evaluation, counter/temporary envelopes and "
            "independent root references. General cost/correctness are Lean "
            "theorems; native sampling is regression evidence."
        ),
    )
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
