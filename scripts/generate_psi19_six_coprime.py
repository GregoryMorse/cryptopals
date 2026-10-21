"""Generate bounded Lean certificates that Ψ₆ and Ψ₁₉ are coprime.

Extended Euclid supplies untrusted coefficients. Lean checks every
coefficient of the resulting Bézout identity before it is used.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import generate_psi11_bezout as psi11  # noqa: E402
from generate_psi7_bezout import add, bezout, lean_list, mul  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402

LEAN = ROOT / "lean"
PREFIX = "SchoofPsi19Six"
BOUND = 196
CHUNK = 3
STAGES = (BOUND + CHUNK - 1) // CHUNK


def rename(source: str) -> str:
    return (
        source.replace("SchoofPsi11PublishedData", f"{PREFIX}Data")
        .replace("SchoofPsi11Published", f"{PREFIX}Coprime")
        .replace("SchoofPsi11CoeffStage", f"{PREFIX}CoeffStage")
        .replace("integerDerivative field coefficients", "lowerFactor")
        .replace("integerDerivative, castCoefficients", "castCoefficients")
    )


def sources() -> list[tuple[str, str]]:
    psi19 = list(array("SchoofPsi19ClassicalData.lean", "psi19"))
    psi6 = list(array("SchoofPsi11SixData.lean", "coefficients"))
    common, left, right = bezout(psi19, psi6)
    assert common == [1]
    assert add(mul(left, psi19), mul(right, psi6)) == [1]
    assert (len(psi19), len(psi6), len(left), len(right)) == (181, 17, 16, 180)
    data = rename(psi11.lean_module(psi19, left, right))
    data = data.replace("< 119", f"< {BOUND}")
    data = data.replace(
        "bezoutLeft.length = 59 ∧ coefficients.length = 61 ∧\n"
        "      bezoutRight.length = 60 ∧\n"
        "      (lowerFactor).length = 60",
        "bezoutLeft.length = 16 ∧ coefficients.length = 181 ∧\n"
        "      bezoutRight.length = 180 ∧\n"
        "      lowerFactor.length = 17",
    )
    assert "bezoutLeft.length = 16 ∧" in data
    data = data.replace(
        "import SchoofIntegerCertificate\n",
        "import SchoofIntegerCertificate\n"
        "import SchoofPsi19ClassicalFinal\n"
        "import SchoofPsi11SixData\n",
    )
    data = data.replace(
        "def bezoutLeft : List ℤ :=",
        f"def lowerFactor : List ℤ :=\n  {lean_list(psi6)}\n\n"
        "def bezoutLeft : List ℤ :=",
    )
    data = data.replace(
        f"end Cryptopals.{PREFIX}Data",
        """theorem coefficients_eq_classical :
    coefficients = Cryptopals.SchoofPsi19ClassicalData.psi19 := by
  decide

theorem lowerFactor_eq_classical_source :
    lowerFactor = Cryptopals.SchoofPsi11SixData.coefficients := by
  decide

""" + f"end Cryptopals.{PREFIX}Data",
    )
    generated = [(f"{PREFIX}Data", data)]
    for stage in range(STAGES):
        start = stage * CHUNK
        source = rename(psi11.coefficient_stage(start, min(start + CHUNK, BOUND)))
        generated.append((f"{PREFIX}CoeffStage{stage}", source))
    final = rename(psi11.final_module())
    final = final[final.index("/-! Assemble"):]
    imports = "".join(
        f"import {PREFIX}CoeffStage{stage}\n" for stage in range(STAGES)
    )
    final = imports + "\n" + final
    final = final.replace("119", str(BOUND))
    first = final.index("  · interval_cases n\n") + len("  · interval_cases n\n")
    last = final.index("  · have outside", first)
    cases = "".join(
        f"    · simpa [Polynomial.coeff_one] using "
        f"Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.coeff_{i}\n"
        for i in range(BOUND)
    )
    final = final[:first] + cases + final[last:]
    first_theorem = final.index("theorem coefficients_squarefree")
    final = final[:first_theorem] + f"""theorem coefficients_coprime_lowerFactor :
    IsCoprime
      (fromCoefficients (castCoefficients field coefficients))
      (fromCoefficients (castCoefficients field lowerFactor)) := by
  have h := polynomial_bezout
  unfold bezoutSum at h
  exact ⟨fromCoefficients (castCoefficients field bezoutLeft),
    fromCoefficients (castCoefficients field bezoutRight), h⟩

end Cryptopals.{PREFIX}Coprime
"""
    generated.append((f"{PREFIX}Coprime", final))
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    lakefile = LEAN / "lakefile.toml"
    lake = lakefile.read_text(encoding="utf-8")
    for name, source in sources():
        path = LEAN / f"{name}.lean"
        if args.check_lean:
            if path.read_text(encoding="utf-8") != source:
                raise SystemExit(f"Generated Lean source differs: {path}")
        elif not path.exists() or path.read_text(encoding="utf-8") != source:
            path.write_text(source, encoding="utf-8")
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake += "\n" + block
            if "Stage" in name:
                lake += 'moreLeanArgs = ["-M", "4096"]\n'
    if not args.check_lean:
        lakefile.write_text(lake.rstrip() + "\n", encoding="utf-8")
    print(f"Generated {STAGES} bounded Psi-19/Psi-6 Bezout stages")


if __name__ == "__main__":
    main()
