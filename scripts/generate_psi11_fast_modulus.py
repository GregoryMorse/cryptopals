"""Generate the kernel-checked monic Ψ₁₁ modulus and reciprocal cells.

The Python values are proposals. Lean verifies the low reciprocal product.
"""

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial

def lean_list(values):
    return "[" + ", ".join(map(str, values)) + "]"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    p = 233970423115425145524320034830162017933
    f = division_polynomial(11, -95051, 11279326, p)
    assert len(f) == 61 and f[-1] == 11
    inv_lead = pow(f[-1], -1, p)
    monic = tuple(c * inv_lead % p for c in f)
    reversed_modulus = monic[::-1]
    inverse = [1]
    for n in range(1, 61):
        inverse.append(
            -sum(reversed_modulus[i] * inverse[n - i]
                 for i in range(1, min(n, 60) + 1)) % p
        )

    content = f"""import SchoofNewtonOutput
import SchoofPsi11PowerCompute

namespace Cryptopals.SchoofPsi11FastModulus
set_option maxRecDepth 8192
set_option maxHeartbeats 0

def modulus : List Int := {lean_list(monic)}
def inverse : List Int := {lean_list(inverse)}

theorem modulus_monic : modulus.getLast? = some 1 := by decide

theorem inverse_low_cells :
    ((Cryptopals.SchoofKaratsuba.karatsuba modulus.reverse inverse).take 60).map
      (fun value => value % ({p} : Int)) =
        1 :: List.replicate 59 0 := by
  decide +kernel

end Cryptopals.SchoofPsi11FastModulus
"""
    output = ROOT / "lean" / "SchoofPsi11FastModulus.lean"
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {output}")
    else:
        output.write_text(content, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
