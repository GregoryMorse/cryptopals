"""Generate kernel-checked source recurrences for published Ψ₉, Ψ₁₀, Ψ₁₇.

Python proposes integer coefficient arrays; each individual source
multiplication or subtraction is checked by Lean's kernel.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import (  # noqa: E402
    add, division_polynomial, multiply, negate,
)
from generate_psi13_classical_source import array  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
NAMESPACE = "Cryptopals.SchoofPsi17ClassicalData"
LOW_COEFFICIENT_CHUNK = 24
HIGH_COEFFICIENT_CHUNK = 8
HIGH_COEFFICIENT_START = 96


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
    sources = {
        "psi3": array("SchoofPsi7PublishedRecurrenceData.lean", "psi3"),
        "psi4": array("SchoofPsi7PublishedRecurrenceData.lean", "psi4"),
        "psi4Square": array("SchoofPsi7PublishedRecurrenceData.lean", "psi4Square"),
        "psi4Cube": array("SchoofPsi7PublishedRecurrenceData.lean", "psi4Cube"),
        "psi5": array("SchoofPsi7PublishedRecurrenceData.lean", "psi5"),
        "psi5Cube": array("SchoofPsi11ElevenData.lean", "psi5Cube"),
        "psi6": array("SchoofPsi11SixData.lean", "coefficients"),
        "psi6Square": array("SchoofPsi11ElevenData.lean", "psi6Square"),
        "psi7": array("SchoofPsi7PublishedData.lean", "coefficients"),
        "psi8": array("SchoofPsi13ClassicalData.lean", "psi8"),
        "psi2Square": array("SchoofPsi7PublishedRecurrenceData.lean", "psi2Square"),
    }
    values = dict(sources)
    operations: list[tuple[str, str, str, str]] = []

    def product(name: str, left: str, right: str) -> None:
        values[name] = multiply(values[left], values[right], FIELD)
        operations.append((name, "multiplyIntegerLoops", left, right))

    def difference(name: str, left: str, right: str) -> None:
        values[name] = add(values[left], negate(values[right], FIELD), FIELD)
        operations.append((name, "sourceIntegerDifference", left, right))

    # Ψ₉ = Ψ₆ Ψ₄³ Ψ₂Sq² - Ψ₃ Ψ₅³.
    product("nineLeftCore", "psi6", "psi4Cube")
    product("nineLeft", "nineLeftCore", "psi2Square")
    product("nineRight", "psi3", "psi5Cube")
    difference("psi9", "nineLeft", "nineRight")

    # Ψ₁₀ = Ψ₄² Ψ₅ Ψ₇ - Ψ₃ Ψ₅ Ψ₆².
    product("tenLeftCore", "psi4Square", "psi5")
    product("tenLeft", "tenLeftCore", "psi7")
    product("tenRightCore", "psi3", "psi5")
    product("tenRight", "tenRightCore", "psi6Square")
    difference("psi10", "tenLeft", "tenRight")

    # Ψ₁₇ = Ψ₁₀ Ψ₈³ Ψ₂Sq² - Ψ₇ Ψ₉³.
    product("eightSquare", "psi8", "psi8")
    product("eightCube", "eightSquare", "psi8")
    product("seventeenLeftCore", "psi10", "eightCube")
    product("seventeenLeft", "seventeenLeftCore", "psi2Square")
    product("nineSquare", "psi9", "psi9")
    product("nineCube", "nineSquare", "psi9")
    product("seventeenRight", "psi7", "nineCube")
    difference("psi17", "seventeenLeft", "seventeenRight")
    if values["psi9"] != division_polynomial(9, -95051, 11279326, FIELD):
        raise ArithmeticError("Ψ₉ recurrence disagrees with independent odd routine")
    if values["psi17"] != division_polynomial(17, -95051, 11279326, FIELD):
        raise ArithmeticError("Ψ₁₇ recurrence disagrees with independent odd routine")
    if len(values["psi17"]) != 145:
        raise ArithmeticError("Ψ₁₇ has the wrong degree")

    aliases = {
        "psi3": "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi3",
        "psi4": "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi4",
        "psi4Square": "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi4Square",
        "psi4Cube": "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi4Cube",
        "psi5": "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi5",
        "psi5Cube": "Cryptopals.SchoofPsi11ElevenData.psi5Cube",
        "psi6": "Cryptopals.SchoofPsi11SixData.coefficients",
        "psi6Square": "Cryptopals.SchoofPsi11ElevenData.psi6Square",
        "psi7": "Cryptopals.SchoofPsi7PublishedData.coefficients",
        "psi8": "Cryptopals.SchoofPsi13ClassicalData.psi8",
        "psi2Square": "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square",
    }
    data = (
        "import SchoofPsi13ClassicalFinal\n\n"
        "/-! Untrusted coefficients for the published ninth, tenth and seventeenth recurrences. -/\n"
        f"namespace {NAMESPACE}\n\n"
        f"abbrev field : Nat := {FIELD}\n\n"
        + "\n".join(f"def {key} : List Int := {value}"
                    for key, value in aliases.items())
        + "\n\n"
        + "\n\n".join(f"def {name} : List Int := {render(values[name])}"
                        for name, *_ in operations)
        + f"\n\nend {NAMESPACE}\n"
    )
    write(LEAN / "SchoofPsi17ClassicalData.lean", data, args.check_lean)
    modules = ["SchoofPsi17ClassicalData"]
    for index, (name, operation, left, right) in enumerate(operations):
        module = f"SchoofPsi17ClassicalStep{index}"
        previous = ("SchoofPsi17ClassicalData" if index == 0
                    else f"SchoofPsi17ClassicalStep{index - 1}")
        if index < 10:
            content = (
                f"import {previous}\n\n"
                f"namespace Cryptopals.{module}\n\n"
                f"open {NAMESPACE}\n"
                "open Cryptopals.SchoofIntBridge\n\n"
                "set_option maxRecDepth 8192\n"
                "set_option maxHeartbeats 0\n\n"
                f"theorem checked : {operation} field {left} {right} = {name} := by\n"
                "  decide +kernel\n\n"
                f"end Cryptopals.{module}\n"
            )
        else:
            # At degree 90 and above, reducing a whole source product in
            # one kernel term exceeds 4 GiB. Check its coefficients instead.
            op_symbol = "*" if operation == "multiplyIntegerLoops" else "-"
            coeff_simp = "Polynomial.coeff_mul" if op_symbol == "*" else "Polynomial.coeff_sub"
            bound = len(values[name])
            coeff_lines = [
                f"theorem coeff_{n} : (denote {name}).coeff {n} =\n"
                f"    (denote {left} {op_symbol} denote {right}).coeff {n} := by\n"
                f"  simp [denote, {coeff_simp},\n"
                "    Cryptopals.SchoofIntBridge.castCoefficients,\n"
                "    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,\n"
                f"    {name}, {left}, {right}]" +
                ("" if index == 16 and n == 143 else
                 "\n  decide")
                for n in range(bound)
            ]
            chunk_names: list[str] = []
            chunk_intervals: list[tuple[int, int]] = []
            if index >= 11:
                start = 0
                while start < bound:
                    width = (LOW_COEFFICIENT_CHUNK
                             if start < HIGH_COEFFICIENT_START
                             else HIGH_COEFFICIENT_CHUNK)
                    end = min(start + width, bound)
                    chunk = f"{module}Chunk{len(chunk_names)}"
                    chunk_previous = previous if not chunk_names else chunk_names[-1]
                    chunk_names.append(chunk)
                    chunk_intervals.append((start, end))
                    chunk_content = (
                        f"import {chunk_previous}\n\n"
                        f"namespace Cryptopals.{chunk}\n\n"
                        f"open {NAMESPACE}\n"
                        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
                        "open Cryptopals.SchoofTorsionRing\n"
                        "open Cryptopals.SchoofIntBridge\n"
                        "open Polynomial\n\n"
                        "set_option maxRecDepth 8192\n"
                        "set_option maxHeartbeats 0\n\n"
                        + "\n\n".join(coeff_lines[start:end])
                        + f"\n\nend Cryptopals.{chunk}\n"
                    )
                    write(LEAN / f"{chunk}.lean", chunk_content, args.check_lean)
                    modules.append(chunk)
                    start = end
            coeffs = "\n\n".join(coeff_lines) if index == 10 else ""
            def chunk_for(coefficient: int) -> int:
                return next(i for i, (start, end) in enumerate(chunk_intervals)
                            if start <= coefficient < end)
            cases = "\n".join(
                f"    · exact " +
                (f"coeff_{n}" if index == 10 else
                 f"Cryptopals.{module}Chunk{chunk_for(n)}.coeff_{n}")
                for n in range(bound)
            )
            degree_right = (
                "    have prodBound := Polynomial.natDegree_mul_le\n"
                f"      (p := denote {left}) (q := denote {right})\n"
                if op_symbol == "*" else
                f"    have prodBound := Polynomial.natDegree_sub_le (denote {left}) (denote {right})\n"
            )
            content = (
                f"import {chunk_names[-1] if chunk_names else previous}\n\n"
                f"namespace Cryptopals.{module}\n\n"
                f"open {NAMESPACE}\n"
                "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
                "open Cryptopals.SchoofTorsionRing\n"
                "open Cryptopals.SchoofIntBridge\n"
                "open Polynomial\n\n"
                "set_option maxRecDepth 8192\n"
                "set_option maxHeartbeats 0\n\n"
                f"{coeffs}\n\n"
                f"theorem checked : denote {name} =\n"
                f"    denote {left} {op_symbol} denote {right} := by\n"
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
                f"    change (denote {right}).natDegree < {len(values[right])} at rightBound\n"
                f"{degree_right}"
                "    have outZero : (denote " + name + ").coeff n = 0 := by\n"
                "      apply Polynomial.coeff_eq_zero_of_natDegree_lt\n"
                "      omega\n"
                f"    have prodZero : (denote {left} {op_symbol} denote {right}).coeff n = 0 := by\n"
                "      apply Polynomial.coeff_eq_zero_of_natDegree_lt\n"
                "      omega\n"
                "    rw [outZero, prodZero]\n\n"
                f"end Cryptopals.{module}\n"
            )
        write(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    expected = set(modules)
    for path in LEAN.glob("SchoofPsi17ClassicalStep*Chunk*.lean"):
        if path.stem in expected:
            continue
        if args.check_lean:
            raise SystemExit(f"Stale generated Lean source: {path}")
        path.unlink()
        stale_block = f'[[lean_lib]]\nname = "{path.stem}"\n'
        if stale_block not in lake_content:
            raise SystemExit(f"Missing Lake target for stale source: {path.stem}")
        stale_section = lake_content.split(stale_block, 1)[1].split(
            "[[lean_lib]]", 1)[0]
        lake_content = lake_content.replace(stale_block + stale_section, "")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
        # The direct list equality for the square of Ψ₈ exceeds the
        # preferred 2304 MiB cap; later products have still larger arrays.
        memory = (3072 if module == "SchoofPsi17ClassicalStep9" else
                  4096 if module == "SchoofPsi17ClassicalStep10" else None)
        if memory is not None:
            cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
            section = lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing {memory} MiB cap: {module}")
                lake_content = lake_content.replace(block, block + cap)
        else:
            section = lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            stale_cap = 'moreLeanArgs = ["-M", "4096"]\n'
            if stale_cap in section:
                if args.check_lean:
                    raise SystemExit(f"Stale memory cap: {module}")
                lake_content = lake_content.replace(block + stale_cap, block)
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(operations)} checked Psi-17 recurrence operations")


if __name__ == "__main__":
    main()
