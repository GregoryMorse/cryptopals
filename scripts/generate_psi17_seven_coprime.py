"""Generate a Lean-checked Bézout certificate for Ψ₁₇ and Ψ₇."""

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
from generate_psi17_lower_coprime import endpoints, begins_group  # noqa: E402

FIELD = 233970423115425145524320034830162017933
BOUND = 168
CHUNK = 3
PREFIX = "SchoofPsi17Seven"


def replace_names(content: str) -> str:
    return (content.replace("SchoofPsi11PublishedData", f"{PREFIX}Data")
            .replace("SchoofPsi11Published", f"{PREFIX}Coprime")
            .replace("SchoofPsi11CoeffStage", f"{PREFIX}CoeffStage")
            .replace("integerDerivative field coefficients", "lowerProduct")
            .replace("integerDerivative, castCoefficients", "castCoefficients")
            .replace("Ψ11", "Ψ17"))


def sources() -> list[tuple[str, str]]:
    psi17 = list(array("SchoofPsi17ClassicalData.lean", "psi17"))
    psi7 = list(array("SchoofPsi7PublishedData.lean", "coefficients"))
    common, left, right = bezout(psi17, psi7)
    assert common == [1]
    assert add(mul(left, psi17), mul(right, psi7)) == [1]
    assert (len(psi17), len(psi7), len(left), len(right)) == (
        145, 25, 24, 144)

    data = replace_names(psi11.lean_module(psi17, left, right))
    data = data.replace("< 119", f"< {BOUND}")
    data, count = re.subn(
        r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
        r"\s+bezoutRight\.length = 60 ∧\n"
        r"\s+\(lowerProduct\)\.length = 60",
        "bezoutLeft.length = 24 ∧ coefficients.length = 145 ∧\n"
        "      bezoutRight.length = 144 ∧\n"
        "      lowerProduct.length = 25", data,
    )
    if count != 1:
        data, count = re.subn(
            r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
            r"\s+bezoutRight\.length = 60 ∧\n"
            r"\s+lowerProduct\.length = 60",
            "bezoutLeft.length = 24 ∧ coefficients.length = 145 ∧\n"
            "      bezoutRight.length = 144 ∧\n"
            "      lowerProduct.length = 25", data,
        )
    assert count == 1
    data = data.replace("import SchoofIntegerCertificate\n",
                        "import SchoofIntegerCertificate\n"
                        "import SchoofPsi17ClassicalFinal\n"
                        "import SchoofPsi7Published\n")
    data = data.replace("def bezoutLeft : List ℤ :=",
                        f"def lowerProduct : List ℤ :=\n"
                        f"  {lean_list(psi7)}\n\n"
                        "def bezoutLeft : List ℤ :=")
    data = data.replace(f"end Cryptopals.{PREFIX}Data", f"""
theorem coefficients_eq_classical :
    coefficients = Cryptopals.SchoofPsi17ClassicalData.psi17 := by
  decide

end Cryptopals.{PREFIX}Data""")
    generated = [(f"{PREFIX}Data", data)]

    source = f'''import {PREFIX}Data

/-! The second Bézout input is exactly the published Ψ₇ source array. -/
namespace Cryptopals.{PREFIX}Source

open Cryptopals.{PREFIX}Data

theorem checked :
    lowerProduct = Cryptopals.SchoofPsi7PublishedData.coefficients := by
  decide

end Cryptopals.{PREFIX}Source
'''
    generated.append((f"{PREFIX}Source", source))

    for start in range(0, BOUND, CHUNK):
        stage = start // CHUNK
        module = replace_names(
            psi11.coefficient_stage(start, min(start + CHUNK, BOUND)))
        if not begins_group(stage):
            module = module.replace(f"import {PREFIX}Data\n",
                                    f"import {PREFIX}CoeffStage{stage - 1}\n", 1)
        generated.append((f"{PREFIX}CoeffStage{stage}", module))

    final = replace_names(psi11.final_module())
    imports_end = final.index("/-! Assemble")
    count = (BOUND + CHUNK - 1) // CHUNK
    imports = "".join(f"import {PREFIX}CoeffStage{n}\n"
                      for n in endpoints(count))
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
    final = final[:first_theorem] + f'''theorem coefficients_coprime_seven :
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
        if name.startswith(f"{PREFIX}CoeffStage"):
            stage = int(name.removeprefix(f"{PREFIX}CoeffStage"))
            memory = 4096 if stage >= 45 else 3072 if stage >= 28 else None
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
    print(f"Generated {len(generated)} Psi-17/Psi-7 certificate modules")


if __name__ == "__main__":
    main()
