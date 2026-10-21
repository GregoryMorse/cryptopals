"""Propose bounded Lean certificates for the published curve's classical Ψ19.

The recurrence is Ψ19 = Ψ11 Ψ9³ - Ψ8 Ψ10³ Ψ₂Sq². Python supplies only
coefficient arrays; each claimed coefficient equality is checked by Lean.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import (  # noqa: E402
    add,
    division_polynomial,
    multiply,
    negate,
)

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
NAMESPACE = "Cryptopals.SchoofPsi19ClassicalData"
CHUNK_WIDTH = 8


def render(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def write(path: Path, content: str, check: bool) -> None:
    if check:
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    origins = {
        "psi8": (
            "SchoofPsi13ClassicalData.lean",
            "psi8",
            "Cryptopals.SchoofPsi13ClassicalData.psi8",
        ),
        "psi10": (
            "SchoofPsi17ClassicalData.lean",
            "psi10",
            "Cryptopals.SchoofPsi17ClassicalData.psi10",
        ),
        "psi11": (
            "SchoofPsi11PublishedData.lean",
            "coefficients",
            "Cryptopals.SchoofPsi11PublishedData.coefficients",
        ),
        "nineCube": (
            "SchoofPsi17ClassicalData.lean",
            "nineCube",
            "Cryptopals.SchoofPsi17ClassicalData.nineCube",
        ),
        "psi2Square": (
            "SchoofPsi7PublishedRecurrenceData.lean",
            "psi2Square",
            "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square",
        ),
    }
    values = {name: array(file, source) for name, (file, source, _) in origins.items()}
    operations: list[tuple[str, str, str, str]] = []

    def product(name: str, left: str, right: str) -> None:
        values[name] = multiply(values[left], values[right], FIELD)
        operations.append((name, "*", left, right))

    def difference(name: str, left: str, right: str) -> None:
        values[name] = add(values[left], negate(values[right], FIELD), FIELD)
        operations.append((name, "-", left, right))

    product("tenSquare", "psi10", "psi10")
    product("tenCube", "tenSquare", "psi10")
    product("left", "psi11", "nineCube")
    product("rightCore", "psi8", "tenCube")
    product("right", "rightCore", "psi2Square")
    difference("psi19", "left", "right")

    independent = division_polynomial(19, -95051, 11279326, FIELD)
    if values["psi19"] != independent or len(independent) != 181:
        raise ArithmeticError(
            "Classical Ψ19 recurrence disagrees with independent routine"
        )

    data = (
        "import SchoofPsi17ClassicalFinal\n"
        "import SchoofPsi11ClassicalFinal\n\n"
        "/-! Proposed Ψ19 recurrence arrays, independently checked below. -/\n"
        f"namespace {NAMESPACE}\n\n"
        f"abbrev field : Nat := {FIELD}\n\n"
        + "\n".join(
            f"def {name} : List Int := {source}"
            for name, (_, _, source) in origins.items()
        )
        + "\n\n"
        + "\n\n".join(
            f"def {name} : List Int := {render(values[name])}"
            for name, *_ in operations
        )
        + f"\n\nend {NAMESPACE}\n"
    )
    write(LEAN / "SchoofPsi19ClassicalData.lean", data, args.check_lean)
    modules = ["SchoofPsi19ClassicalData"]
    previous = modules[0]
    for index, (name, symbol, left, right) in enumerate(operations):
        stem = f"SchoofPsi19ClassicalStep{index}"
        bound = len(values[name])
        chunks: list[str] = []
        for start in range(0, bound, CHUNK_WIDTH):
            end = min(start + CHUNK_WIDTH, bound)
            chunk = f"{stem}Chunk{len(chunks)}"
            lines = []
            for n in range(start, end):
                simp = (
                    "Polynomial.coeff_mul" if symbol == "*" else "Polynomial.coeff_sub"
                )
                lines.append(
                    f"theorem coeff_{n} : (denote {name}).coeff {n} =\n"
                    f"    (denote {left} {symbol} denote {right}).coeff {n} := by\n"
                    f"  simp [denote, {simp},\n"
                    "    Cryptopals.SchoofIntBridge.castCoefficients,\n"
                    "    Cryptopals.SchoofTorsionRing."
                    "fromCoefficients_coeff_in_range,\n"
                    f"    {name}, {left}, {right}] <;> decide"
                )
            content = (
                f"import {previous}\n\n"
                f"/-! Kernel-checked Ψ19 coefficient cells {start}–{end - 1}. -/\n"
                f"namespace Cryptopals.{chunk}\n\n"
                f"open {NAMESPACE}\n"
                "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
                "open Cryptopals.SchoofTorsionRing\n"
                "open Cryptopals.SchoofIntBridge\n"
                "open Polynomial\n\n"
                "set_option maxRecDepth 8192\n"
                "set_option maxHeartbeats 0\n\n"
                + "\n\n".join(lines)
                + f"\n\nend Cryptopals.{chunk}\n"
            )
            write(LEAN / f"{chunk}.lean", content, args.check_lean)
            modules.append(chunk)
            chunks.append(chunk)
            previous = chunk

        cases = "\n".join(
            f"    · exact Cryptopals.{chunks[n // CHUNK_WIDTH]}.coeff_{n}"
            for n in range(bound)
        )
        right_degree = (
            "    have productBound := Polynomial.natDegree_mul_le\n"
            f"      (p := denote {left}) (q := denote {right})\n"
            if symbol == "*"
            else (
                "    have productBound := Polynomial.natDegree_sub_le "
                f"(denote {left}) (denote {right})\n"
            )
        )
        content = (
            f"import {previous}\n\n"
            f"namespace Cryptopals.{stem}\n\n"
            f"open {NAMESPACE}\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Polynomial\n\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : denote {name} =\n"
            f"    denote {left} {symbol} denote {right} := by\n"
            "  apply Polynomial.ext\n"
            "  intro n\n"
            f"  by_cases within : n < {bound}\n"
            "  · interval_cases n\n"
            f"{cases}\n"
            "  · have outBound := fromCoefficients_natDegree_lt_length\n"
            f"      (castCoefficients field {name}) (by decide)\n"
            "    have leftBound := fromCoefficients_natDegree_lt_length\n"
            f"      (castCoefficients field {left}) (by decide)\n"
            "    have rightBound := fromCoefficients_natDegree_lt_length\n"
            f"      (castCoefficients field {right}) (by decide)\n"
            "    simp only [castCoefficients_length] at outBound leftBound rightBound\n"
            f"    have lengths : {name}.length = {bound} ∧\n"
            f"        {left}.length = {len(values[left])} ∧\n"
            f"        {right}.length = {len(values[right])} := by decide\n"
            "    rcases lengths with ⟨ho, hl, hr⟩\n"
            "    rw [ho] at outBound\n"
            "    rw [hl] at leftBound\n"
            "    rw [hr] at rightBound\n"
            f"    change (denote {name}).natDegree < {bound} at outBound\n"
            f"    change (denote {left}).natDegree < {len(values[left])} at leftBound\n"
            f"    change (denote {right}).natDegree < "
            f"{len(values[right])} at rightBound\n"
            f"{right_degree}"
            f"    have outZero : (denote {name}).coeff n = 0 := by\n"
            "      apply Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      omega\n"
            f"    have productZero : (denote {left} {symbol} "
            f"denote {right}).coeff n = 0 := by\n"
            "      apply Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      omega\n"
            "    rw [outZero, productZero]\n\n"
            f"end Cryptopals.{stem}\n"
        )
        write(LEAN / f"{stem}.lean", content, args.check_lean)
        modules.append(stem)
        previous = stem

    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(operations)} psi19 operations across {len(modules)} modules")


if __name__ == "__main__":
    main()
