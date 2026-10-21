"""Propose the Psi-17 Newton quotient data; Lean checks every identity.

This deliberately reuses the independently checked classical Psi-17 source
instead of replacing its root/correspondence proofs with generated data.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402

FIELD = 233970423115425145524320034830162017933
ELL = 17
DEGREE = (ELL * ELL - 1) // 2


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    source = division_polynomial(ELL, -95051, 11279326, FIELD)
    classical = array("SchoofPsi17ClassicalData.lean", "psi17")
    if source != classical or len(source) != DEGREE + 1 or source[-1] != ELL:
        raise ArithmeticError("Psi-17 source disagrees with classical recurrence")
    inverse_lead = pow(ELL, -1, FIELD)
    monic = tuple(coefficient * inverse_lead % FIELD for coefficient in source)
    reverse = monic[::-1]
    inverse = [1]
    for index in range(1, DEGREE + 1):
        inverse.append(-sum(reverse[offset] * inverse[index - offset]
                            for offset in range(1, index + 1)) % FIELD)
    if inverse_lead != 68814830328066219271858833773577064098:
        raise ArithmeticError("inverse lead disagrees with the source proof")
    if any(sum(reverse[k] * inverse[i - k] for k in range(i + 1)) % FIELD
           != (1 if i == 0 else 0) for i in range(DEGREE)):
        raise ArithmeticError("Newton reciprocal does not satisfy low-cell law")

    lean_list = lambda values: "[" + ", ".join(map(str, values)) + "]"
    modulus = f"""import SchoofNewtonOutput
import SchoofPsi17PowerCompute

/-! Untrusted Newton data for the classical Psi-17 quotient. -/
namespace Cryptopals.SchoofPsi17FastModulus

set_option maxRecDepth 8192
set_option maxHeartbeats 0

def modulus : List Int := {lean_list(monic)}
def inverse : List Int := {lean_list(inverse)}

theorem modulus_monic : modulus.getLast? = some 1 := by decide

theorem inverse_low_cells :
    ((Cryptopals.SchoofKaratsuba.karatsuba modulus.reverse inverse).take 144).map
      (fun value => value % ({FIELD} : Int)) =
        1 :: List.replicate 143 0 := by
  decide +kernel

end Cryptopals.SchoofPsi17FastModulus
"""
    template = (ROOT / "lean" / "SchoofPsi13FastProof.lean").read_text(
        encoding="utf-8")
    proof = template.replace("SchoofPsi13", "SchoofPsi17")
    for old, new in ((168, 288), (85, 145), (84, 144), (83, 143),
                     (13, 17)):
        proof = re.sub(rf"(?<!\d){old}(?!\d)", str(new), proof)
    outputs = {
        "SchoofPsi17FastModulus.lean": modulus,
        "SchoofPsi17FastProof.lean": proof,
    }
    for name, content in outputs.items():
        save(ROOT / "lean" / name, content, args.check_lean)
    lakefile = ROOT / "lean" / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in outputs:
        module = name.removesuffix(".lean")
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print("Generated Psi-17 quotient and Newton reciprocal proof obligations")


if __name__ == "__main__":
    main()
