"""Generate small, kernel-checkable steps for the psi-five Frobenius power.

The Python arithmetic proposes coefficients only. Lean checks every modular
product against the source-shaped integer-array reducer; no Python result is
accepted as a proof.
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial
from Python.Set8.schoof import _PolynomialQuotient


FIELD = 233970423115425145524320034830162017933
A, B = -95051, 11279326


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(str(value) for value in values) + "]"


CHUNK_SIZE = 48


def generate_ladder(
    kind: str, base: tuple[int, ...], exponent: int
) -> list[tuple[str, int, int]]:
    modulus = division_polynomial(5, A, B, FIELD)
    quotient = _PolynomialQuotient(FIELD, modulus)
    exponent_bits = bin(exponent)[3:]  # Skip leading one: start at base.
    instructions: list[str] = []
    for bit in exponent_bits:
        instructions.append("square")
        if bit == "1":
            instructions.append("multiply")

    current = quotient.reduce(base)
    files: list[tuple[str, int, int]] = []
    seen_exponent = 1
    base_array = lean_list(current)
    for chunk_index in range(0, len(instructions), CHUNK_SIZE):
        chunk = instructions[chunk_index : chunk_index + CHUNK_SIZE]
        module = f"SchoofPsi5{kind}Stage{chunk_index // CHUNK_SIZE}"
        namespace = f"Cryptopals.{module}"
        chunk_start_exponent = seen_exponent
        transitions: list[tuple[int, str, int, int]] = []
        previous_module = (
            f"SchoofPsi5{kind}Stage{chunk_index // CHUNK_SIZE - 1}"
            if chunk_index else None
        )
        lines = [
            f"import {previous_module or 'SchoofPsi5SquareCompute'}",
            "",
            f"/-! Kernel-checked {kind} ladder products {chunk_index + 1}"
            f"–{chunk_index + len(chunk)}. Generated from the manual quotient route. -/",
            f"namespace {namespace}",
            "set_option maxRecDepth 8192",
            "set_option maxHeartbeats 0",
            "private def mulMod (left right : List Int) : List Int :=",
            "  Cryptopals.SchoofPsi5SquareCompute.mulMod left right",
            f"def value0 : List Int := {lean_list(current)}",
            "",
        ]
        if previous_module:
            lines.extend(
                [
                    f"theorem boundary : value0 = Cryptopals.{previous_module}.value{CHUNK_SIZE} := by",
                    "  decide",
                    "",
                ]
            )
        for local_number, instruction in enumerate(chunk, 1):
            operand = current if instruction == "square" else base
            following = quotient.mul(current, operand)
            previous_exponent = seen_exponent
            seen_exponent = (
                2 * seen_exponent if instruction == "square" else seen_exponent + 1
            )
            transitions.append(
                (local_number, instruction, previous_exponent, seen_exponent)
            )
            operand_name = (
                f"value{local_number - 1}"
                if instruction == "square"
                else lean_list(quotient.reduce(base))
            )
            lines.extend(
                [
                    f"def value{local_number} : List Int := {lean_list(following)}",
                    f"theorem step{chunk_index + local_number} : "
                    f"mulMod value{local_number - 1} {operand_name} "
                    f"= value{local_number} := by",
                    "  decide +kernel",
                    "",
                ]
            )
            current = following
        lines.extend(
            [
                "theorem ladder",
                "    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)",
                "    (mulMeaning : ∀ left right,",
                "      denote (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =",
                "        denote left * denote right)",
                f"    (baseMeaning : denote {base_array} = base)",
                f"    (start : denote value0 = base ^ {chunk_start_exponent}) :",
                f"    denote value{len(chunk)} = base ^ {seen_exponent} := by",
                "  have h0 := start",
            ]
        )
        for local_number, instruction, before, after in transitions:
            previous = f"value{local_number - 1}"
            operand = previous if instruction == "square" else base_array
            lines.extend(
                [
                    f"  have h{local_number} : "
                    f"denote value{local_number} = base ^ {after} := by",
                    "    calc",
                    f"      denote value{local_number} = denote "
                    f"(Cryptopals.SchoofPsi5SquareCompute.mulMod "
                    f"{previous} {operand}) :=",
                    f"        (congrArg denote step{chunk_index + local_number}).symm",
                    f"      _ = denote {previous} * denote {operand} := "
                    f"mulMeaning {previous} {operand}",
                ]
            )
            if instruction == "square":
                lines.extend(
                    [
                        f"      _ = base ^ {before} * base ^ {before} := by "
                        f"rw [h{local_number - 1}]",
                        f"      _ = base ^ {after} := by",
                        f"        calc",
                        f"          _ = base ^ ({before} + {before}) := "
                        f"(pow_add base {before} {before}).symm",
                        f"          _ = base ^ {after} := by rfl",
                    ]
                )
            else:
                lines.extend(
                    [
                        f"      _ = base ^ {before} * base := by "
                        f"rw [h{local_number - 1}, baseMeaning]",
                        f"      _ = base ^ {after} := by",
                        f"        calc",
                        f"          _ = base ^ ({before} + 1) := "
                        f"(pow_succ base {before}).symm",
                        f"          _ = base ^ {after} := by rfl",
                    ]
                )
        lines.extend([f"  exact h{len(chunk)}", ""])
        lines.extend(
            [
                f"end {namespace}",
                "",
            ]
        )
        output = ROOT / "lean" / f"{module}.lean"
        output.write_text("\n".join(lines), encoding="utf-8")
        files.append((module, len(chunk), seen_exponent))
    if seen_exponent != exponent:
        raise AssertionError((kind, seen_exponent, exponent))
    print(f"{kind}: {len(instructions)} checked products in {len(files)} modules")
    return files


def aggregate_ladder(
    kind: str, files: list[tuple[str, int, int]], base_array: tuple[int, ...]
) -> list[str]:
    first = files[0][0]
    last, final_steps, final_exponent = files[-1]
    lines = [
        f"theorem {kind.lower()}_ladder",
        "    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)",
        "    (mulMeaning : ∀ left right,",
        "      denote (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =",
        "        denote left * denote right)",
        f"    (baseMeaning : denote {lean_list(base_array)} = base) :",
        f"    denote Cryptopals.{last}.value{final_steps} =",
        f"      base ^ {final_exponent} := by",
        f"  have h0 : denote Cryptopals.{first}.value0 = base ^ 1 := by",
        f"    simpa only [Cryptopals.{first}.value0, pow_one] using baseMeaning",
    ]
    for index in range(1, len(files)):
        previous, previous_steps, previous_exponent = files[index - 1]
        current = files[index][0]
        lines.extend(
            [
                f"  have h{index} : denote Cryptopals.{current}.value0 = "
                f"base ^ {previous_exponent} := by",
                f"    rw [Cryptopals.{current}.boundary]",
                f"    exact Cryptopals.{previous}.ladder "
                f"denote base mulMeaning baseMeaning h{index - 1}",
            ]
        )
    lines.extend(
        [
            f"  exact Cryptopals.{last}.ladder "
            f"denote base mulMeaning baseMeaning h{len(files) - 1}",
            "",
        ]
    )
    return lines


def main() -> None:
    x_files = generate_ladder("X", (0, 1), FIELD * FIELD)
    y_files = generate_ladder("YRatio", (B, A, 0, 1), (FIELD * FIELD - 1) // 2)
    output = ROOT / "lean" / "SchoofPsi5SquareStages.lean"
    output.write_text(
        "\n".join(f"import {name}" for name, _, _ in x_files + y_files)
        + "\n\n/-! Complete binary powers from individually kernel-checked products. -/\n"
        + "namespace Cryptopals.SchoofPsi5SquareStages\n\n"
        + "\n".join(aggregate_ladder("X", x_files, (0, 1)))
        + "\n".join(
            aggregate_ladder(
                "YRatio", y_files, _PolynomialQuotient(
                    FIELD, division_polynomial(5, A, B, FIELD)
                ).reduce((B, A, 0, 1))
            )
        )
        + "end Cryptopals.SchoofPsi5SquareStages\n",
        encoding="utf-8",
    )
    print(output)


if __name__ == "__main__":
    main()
