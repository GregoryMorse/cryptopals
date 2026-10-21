"""Generate per-coefficient Lean certificates for Psi-13 squarefreeness.

The extended-Euclidean output is untrusted data. Lean verifies every
coefficient of the resulting polynomial Bezout identity.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from generate_psi7_bezout import bezout  # noqa: E402
import generate_psi11_bezout as psi11  # noqa: E402

FIELD = 233970423115425145524320034830162017933
COEFFICIENT_BOUND = 167
CHUNK_SIZE = 3


def replace_names(content: str) -> str:
    return (content.replace("SchoofPsi11PublishedData", "SchoofPsi13BezoutData")
            .replace("SchoofPsi11Published", "SchoofPsi13Bezout")
            .replace("SchoofPsi11CoeffStage", "SchoofPsi13CoeffStage")
            .replace("Ψ11", "Ψ13"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    coefficients = list(division_polynomial(13, -95051, 11279326, FIELD))
    derivative = [(index * value) % FIELD
                  for index, value in enumerate(coefficients)][1:]
    common, left, right = bezout(coefficients, derivative)
    assert common == [1]
    assert (len(coefficients), len(derivative), len(left), len(right)) == (85, 84, 83, 84)

    data = replace_names(psi11.lean_module(coefficients, left, right))
    data = data.replace("< 119", "< 167")
    data = data.replace(
        "bezoutLeft.length = 59 ∧ coefficients.length = 61 ∧\n"
        "      bezoutRight.length = 60 ∧\n"
        "      (integerDerivative field coefficients).length = 60",
        "bezoutLeft.length = 83 ∧ coefficients.length = 85 ∧\n"
        "      bezoutRight.length = 84 ∧\n"
        "      (integerDerivative field coefficients).length = 84",
    )
    if "bezoutLeft.length = 59" in data:
        raise ArithmeticError("failed to specialize degree bounds")
    data = data.replace("import SchoofIntegerCertificate\n",
                        "import SchoofIntegerCertificate\nimport SchoofPsi13PublishedData\n")
    data = data.replace("end Cryptopals.SchoofPsi13BezoutData", """theorem coefficients_eq_published :
    coefficients = Cryptopals.SchoofPsi13PublishedData.coefficients := by
  decide

end Cryptopals.SchoofPsi13BezoutData""")
    generated: list[tuple[str, str]] = [("SchoofPsi13BezoutData", data)]
    for start in range(0, COEFFICIENT_BOUND, CHUNK_SIZE):
        old = psi11.coefficient_stage(start, min(start + CHUNK_SIZE, COEFFICIENT_BOUND))
        generated.append((f"SchoofPsi13CoeffStage{start // CHUNK_SIZE}",
                          replace_names(old)))
    final = replace_names(psi11.final_module())
    imports_end = final.index("/-! Assemble")
    imports = "".join(f"import SchoofPsi13CoeffStage{index}\n"
                      for index in range((COEFFICIENT_BOUND + CHUNK_SIZE - 1) // CHUNK_SIZE))
    final = imports + "\n" + final[imports_end:]
    final = final.replace("119", "167")
    first_case = final.index("  · interval_cases n\n") + len("  · interval_cases n\n")
    last_case = final.index("  · have outside", first_case)
    cases = "".join(
        f"    · simpa [Polynomial.coeff_one] using "
        f"Cryptopals.SchoofPsi13CoeffStage{index // CHUNK_SIZE}.coeff_{index}\n"
        for index in range(COEFFICIENT_BOUND)
    )
    final = final[:first_case] + cases + final[last_case:]
    generated.append(("SchoofPsi13Bezout", final))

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
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(generated)} Psi-13 Bezout modules")


if __name__ == "__main__":
    main()
