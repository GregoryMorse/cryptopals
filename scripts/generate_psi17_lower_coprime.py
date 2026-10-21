"""Propose and Lean-check a Bézout identity for Ψ₁₇ and Ψ₈·Ψ₉.

The Python Euclidean calculation is untrusted. Generated Lean modules check
every coefficient, while a separate source product check links Ψ₈·Ψ₉ to
the previously verified division-polynomial arrays.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402
from generate_psi7_bezout import add, bezout, lean_list, mul  # noqa: E402
import generate_psi11_bezout as psi11  # noqa: E402

FIELD = 233970423115425145524320034830162017933
BOUND = 214
CHUNK = 3
GROUP = 8
HIGH_START = 48
HIGH_GROUP = 4
PREFIX = "SchoofPsi17Lower"


def endpoints(stage_count: int) -> list[int]:
    starts = list(range(0, min(stage_count, HIGH_START), GROUP))
    starts += list(range(HIGH_START, stage_count, HIGH_GROUP))
    return [min(start + (GROUP if start < HIGH_START else HIGH_GROUP),
                stage_count) - 1 for start in starts]


def begins_group(stage: int) -> bool:
    return stage == 0 or (stage < HIGH_START and stage % GROUP == 0) or (
        stage >= HIGH_START and (stage - HIGH_START) % HIGH_GROUP == 0)


def replace_names(content: str) -> str:
    return (content.replace("SchoofPsi11PublishedData", f"{PREFIX}Data")
            .replace("SchoofPsi11Published", f"{PREFIX}Coprime")
            .replace("SchoofPsi11CoeffStage", f"{PREFIX}CoeffStage")
            .replace("integerDerivative field coefficients", "lowerProduct")
            .replace("integerDerivative, castCoefficients", "castCoefficients")
            .replace("Ψ11", "Ψ17"))


def sources() -> list[tuple[str, str]]:
    psi17 = list(array("SchoofPsi17ClassicalData.lean", "psi17"))
    psi8 = list(array("SchoofPsi13ClassicalData.lean", "psi8"))
    psi9 = list(array("SchoofPsi17ClassicalData.lean", "psi9"))
    lower = mul(psi8, psi9)
    common, left, right = bezout(psi17, lower)
    assert common == [1]
    assert add(mul(left, psi17), mul(right, lower)) == [1]
    assert (len(psi17), len(lower), len(left), len(right)) == (
        145, 71, 70, 144)

    data = replace_names(psi11.lean_module(psi17, left, right))
    data = data.replace("< 119", "< 214")
    data, length_replacements = re.subn(
        r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
        r"\s+bezoutRight\.length = 60 ∧\n"
        r"\s+\(lowerProduct\)\.length = 60",
        "bezoutLeft.length = 70 ∧ coefficients.length = 145 ∧\n"
        "      bezoutRight.length = 144 ∧\n"
        "      lowerProduct.length = 71",
        data,
    )
    if length_replacements != 1:
        # The original expression may be unparenthesized after replacement.
        data, length_replacements = re.subn(
            r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
            r"\s+bezoutRight\.length = 60 ∧\n"
            r"\s+lowerProduct\.length = 60",
            "bezoutLeft.length = 70 ∧ coefficients.length = 145 ∧\n"
            "      bezoutRight.length = 144 ∧\n"
            "      lowerProduct.length = 71",
            data,
        )
    assert length_replacements == 1
    data = data.replace("import SchoofIntegerCertificate\n",
                        "import SchoofIntegerCertificate\n"
                        "import SchoofPsi17ClassicalFinal\n")
    data = data.replace("def bezoutLeft : List ℤ :=",
                        f"def lowerProduct : List ℤ :=\n  {lean_list(lower)}\n\n"
                        "def bezoutLeft : List ℤ :=")
    data = data.replace(f"end Cryptopals.{PREFIX}Data", f"""
theorem coefficients_eq_classical :
    coefficients = Cryptopals.SchoofPsi17ClassicalData.psi17 := by
  decide

end Cryptopals.{PREFIX}Data""")
    generated: list[tuple[str, str]] = [(f"{PREFIX}Data", data)]

    product = f'''import {PREFIX}Data

/-! Link the untrusted lower-product array to the checked source loop. -/
namespace Cryptopals.{PREFIX}Product

open Cryptopals.{PREFIX}Data
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    lowerProduct = multiplyIntegerLoops field
      Cryptopals.SchoofPsi13ClassicalData.psi8
      Cryptopals.SchoofPsi17ClassicalData.psi9 := by
  decide +kernel

end Cryptopals.{PREFIX}Product
'''
    generated.append((f"{PREFIX}Product", product))

    for start in range(0, BOUND, CHUNK):
        stage = start // CHUNK
        source = replace_names(
            psi11.coefficient_stage(start, min(start + CHUNK, BOUND)))
        if not begins_group(stage):
            source = source.replace(f"import {PREFIX}Data\n",
                                    f"import {PREFIX}CoeffStage{stage - 1}\n",
                                    1)
        generated.append((f"{PREFIX}CoeffStage{stage}", source))

    final = replace_names(psi11.final_module())
    imports_end = final.index("/-! Assemble")
    stage_count = (BOUND + CHUNK - 1) // CHUNK
    imports = "".join(f"import {PREFIX}CoeffStage{n}\n"
                      for n in endpoints(stage_count))
    final = imports + "\n" + final[imports_end:]
    final = final.replace("119", str(BOUND))
    first_case = final.index("  · interval_cases n\n") + len(
        "  · interval_cases n\n")
    last_case = final.index("  · have outside", first_case)
    cases = "".join(
        f"    · simpa [Polynomial.coeff_one] using "
        f"Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.coeff_{i}\n"
        for i in range(BOUND)
    )
    final = final[:first_case] + cases + final[last_case:]
    first_theorem = final.index("theorem coefficients_squarefree")
    final = final[:first_theorem] + f'''theorem coefficients_coprime_lowerProduct :
    IsCoprime
      (fromCoefficients (castCoefficients field coefficients))
      (fromCoefficients (castCoefficients field lowerProduct)) := by
  have h := polynomial_bezout
  unfold bezoutSum at h
  exact ⟨fromCoefficients (castCoefficients field bezoutLeft),
    fromCoefficients (castCoefficients field bezoutRight), h⟩

end Cryptopals.{PREFIX}Coprime
'''
    generated.append((f"{PREFIX}Coprime", final))
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    generated = sources()
    lakefile = ROOT / "lean" / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for name, content in generated:
        path = ROOT / "lean" / f"{name}.lean"
        if args.check_lean:
            if path.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Generated Lean source differs: {path}")
        elif not path.exists() or path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake_content += "\n" + block
        if name == f"{PREFIX}Product":
            memory = 4096
        elif name.startswith(f"{PREFIX}CoeffStage"):
            stage = int(name.removeprefix(f"{PREFIX}CoeffStage"))
            memory = 4096 if stage >= 50 else 3072 if stage >= 32 else None
        else:
            memory = None
        if memory is not None:
            cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
            section = lake_content.split(block, 1)[1].split(
                "[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing {memory} MiB cap for {name}")
                lake_content = lake_content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(generated)} Psi-17 lower-coprime modules")


if __name__ == "__main__":
    main()
