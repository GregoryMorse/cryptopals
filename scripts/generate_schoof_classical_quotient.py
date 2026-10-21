"""Propose fast quotient certificates tied to a checked classical Ψ_ell.

Python supplies coefficient lists and a Newton reciprocal. Lean checks
their identities and proves the quotient operations' meaning at every root.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


def save(path: Path, source: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != source:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != source:
        path.write_text(source, encoding="utf-8")


def lean_list(values: tuple[int, ...] | list[int]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def specialize(source: str, ell: int, degree: int) -> str:
    replacements = {17: ell, 144: degree, 145: degree + 1,
                    143: degree - 1, 288: 2 * degree}
    source = re.sub(
        r"(?<!\d)(17|144|145|143|288)(?!\d)",
        lambda match: str(replacements[int(match[0])]), source,
    )
    return source.replace("Ψ₁₇", f"Ψ_{ell}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ell", type=int)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ell = args.ell
    if ell < 3 or ell % 2 == 0 or any(
        ell % divisor == 0 for divisor in range(3, int(ell**0.5) + 1, 2)
    ):
        raise ValueError("ell must be an odd auxiliary prime")
    if ell < 19:
        raise ValueError("Use the existing reference generators for primes below 19")
    degree = (ell * ell - 1) // 2
    coefficients = division_polynomial(ell, -95051, 11279326, FIELD)
    if coefficients != array(f"SchoofPsi{ell}ClassicalData.lean", f"psi{ell}"):
        raise ArithmeticError(
            "Candidate disagrees with the classical coefficient source")
    if len(coefficients) != degree + 1 or coefficients[-1] != ell:
        raise ArithmeticError(
            "Incorrect division-polynomial degree or leading coefficient")
    inverse_lead = pow(ell, -1, FIELD)
    monic = tuple(coefficient * inverse_lead % FIELD for coefficient in coefficients)
    reverse = monic[::-1]
    inverse = [1]
    for index in range(1, degree + 1):
        inverse.append(-sum(reverse[offset] * inverse[index - offset]
                            for offset in range(1, index + 1)) % FIELD)
    prefix = f"SchoofPsi{ell}"
    compute = specialize((LEAN / "SchoofPsi17PowerCompute.lean").read_text(
        encoding="utf-8"), ell, degree)
    compute = compute.replace(
        "68814830328066219271858833773577064098", str(inverse_lead))
    # Numerical certificates need the literal arithmetic, not the full
    # classical-torsion proof graph. Keep the declaration names stable so
    # the separately checked root bridge supplies their geometric meaning.
    arithmetic_start = compute.index("abbrev field")
    geometry_start = compute.index("theorem source_represents_classical")
    arithmetic_body = compute[arithmetic_start:geometry_start]
    curve_start = arithmetic_body.index("private abbrev W")
    curve_stop = arithmetic_body.index("private instance", curve_start)
    curve = arithmetic_body[curve_start:curve_stop]
    arithmetic_body = arithmetic_body[:curve_start] + arithmetic_body[curve_stop:]
    arithmetic_body = arithmetic_body.replace(
        f"Cryptopals.{prefix}ClassicalData.psi{ell}.dropLast",
        lean_list(coefficients[:-1]),
    )
    arithmetic = f"""import SchoofIntegerCertificate
import PrattField

/-! Literal quotient arithmetic, independent of the classical torsion proofs.
The companion PowerCompute module proves the source/classical connection. -/
namespace Cryptopals.{prefix}PowerCompute

set_option maxRecDepth 8192

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

{arithmetic_body}end Cryptopals.{prefix}PowerCompute
"""
    compute = f"""import {prefix}ClassicalFinal
import {prefix}PowerArithmetic

/-! Connect the literal quotient arithmetic to the classical division polynomial. -/
namespace Cryptopals.{prefix}PowerCompute

set_option maxRecDepth 8192

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

{curve}{compute[geometry_start:]}"""
    modulus = f"""import SchoofNewtonOutput
import {prefix}PowerArithmetic

/-! Proposed monic classical Ψ_{ell} modulus and Newton reciprocal. -/
namespace Cryptopals.{prefix}FastModulus

set_option maxRecDepth 8192
set_option maxHeartbeats 0

def modulus : List Int := {lean_list(monic)}
def inverse : List Int := {lean_list(inverse)}

theorem modulus_monic : modulus.getLast? = some 1 := by decide

theorem inverse_low_cells :
    ((Cryptopals.SchoofKaratsuba.karatsuba modulus.reverse inverse).take {degree}).map
      (fun value => value % ({FIELD} : Int)) =
        1 :: List.replicate {degree - 1} 0 := by
  decide +kernel

end Cryptopals.{prefix}FastModulus
"""
    outputs = {f"{prefix}PowerArithmetic": arithmetic,
               f"{prefix}PowerCompute": compute,
               f"{prefix}FastModulus": modulus}
    for suffix in ("FastProof", "FastPair", "RootBridge"):
        source = specialize(
            (LEAN / f"SchoofPsi17{suffix}.lean").read_text(encoding="utf-8"),
            ell, degree,
        )
        if suffix == "RootBridge":
            source = source.replace(
                f"import {prefix}FastProof\n",
                f"import {prefix}FastProof\nimport {prefix}PowerCompute\n",
            )
        outputs[f"{prefix}{suffix}"] = source
    lakefile = LEAN / "lakefile.toml"
    lake = lakefile.read_text(encoding="utf-8")
    for name, source in outputs.items():
        save(LEAN / f"{name}.lean", source, args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake.rstrip() + "\n", encoding="utf-8")
    print(f"Generated six classical Psi-{ell} quotient modules (degree {degree})")


if __name__ == "__main__":
    main()
