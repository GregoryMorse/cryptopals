"""Generate small, isolated Psi-11 scan-denominator unit certificates.

Python proposes inverses; Lean checks both products using the verified
fast quotient reducer. Isolating the arrays avoids loading the large scan.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import (  # noqa: E402
    divide, division_polynomial, multiply,
)
from Python.Set8.schoof import (  # noqa: E402
    _TorsionComponent, _polynomial_inverse_mod,
)

FIELD = 233970423115425145524320034830162017933


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def snake(name: str) -> str:
    return "".join("_" + c.lower() if c.isupper() else c for c in name).lstrip("_")


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    modulus = division_polynomial(11, -95051, 11279326, FIELD)
    ring = _TorsionComponent(FIELD, -95051, 11279326, modulus)
    point = (ring.x, ring.y, ring.one)
    first, second = ring.frobenius_points(FIELD)
    first_double = ring.double(first)
    two = ring.double(point)
    three = ring.add_points(point, two)
    four = ring.double(two)
    seven = ring.add_points(three, four)
    z1_sq = ring.mul(first[2], first[2])
    z2_sq = ring.mul(first_double[2], first_double[2])
    candidate_h = ring.sub(
        ring.mul(first_double[0], z1_sq),
        ring.mul(first[0], z2_sq),
    )
    if candidate_h[1]:
        raise ArithmeticError("candidate addition H is not a scalar polynomial")
    target = ring.add_points(second, seven)
    candidate = ring.scale_point(first, 3)
    if first_double[2][0] or three[2][0] or four[2][0] or seven[2][1]:
        raise ArithmeticError("unexpected Z parity in scalar source path")
    values = {
        "Target": target[2][0],
        "Candidate": candidate[2][1],
        "Cubic": (11279326, -95051, 0, 1),
        "CandidateH": candidate_h[0],
        "FirstDoubleZ": first_double[2][1],
        "ThreeZ": three[2][1],
        "FourZ": four[2][1],
        "SevenZ": seven[2][0],
    }

    for kind, value in values.items():
        inverse = _polynomial_inverse_mod(value, modulus, FIELD)
        product = multiply(value, inverse, FIELD)
        _, remainder = divide(product, modulus, FIELD)
        if remainder != (1,):
            raise ArithmeticError(f"{kind} inverse failed source-ring check")
        module = f"SchoofPsi11Scan{kind}UnitData"
        content = f"""import SchoofPsi11FastProof

namespace Cryptopals.{module}

def value : List Int := {lean_list(value)}
def inverse : List Int := {lean_list(inverse)}

end Cryptopals.{module}
"""
        save(ROOT / "lean" / f"{module}.lean", content, args.check_lean)

    imports = "\n".join(
        f"import SchoofPsi11Scan{kind}UnitData" for kind in values
    )
    theorems = "\n\n".join(
        f"""theorem {snake(kind)}_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11Scan{kind}UnitData.value
      Cryptopals.SchoofPsi11Scan{kind}UnitData.inverse = [1] := by
  decide +kernel"""
        for kind in values
    )
    certificate = f"""{imports}

/-! Proposed quotient inverses are checked by the kernel against the
    fast reducer, whose equality with polynomial remainders is proved. -/
namespace Cryptopals.SchoofPsi11ScanUnitCertificate
set_option maxRecDepth 8192
set_option maxHeartbeats 0

{theorems}

end Cryptopals.SchoofPsi11ScanUnitCertificate
"""
    save(ROOT / "lean" / "SchoofPsi11ScanUnitCertificate.lean",
         certificate, args.check_lean)

    if not args.check_lean:
        lakefile = ROOT / "lean" / "lakefile.toml"
        content = lakefile.read_text(encoding="utf-8")
        for module in [f"SchoofPsi11Scan{kind}UnitData" for kind in values] + [
            "SchoofPsi11ScanUnitCertificate"
        ]:
            block = f'[[lean_lib]]\nname = "{module}"\n'
            if block not in content:
                content += "\n" + block
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {len(values)} proposed Psi-11 scan-unit certificates")


if __name__ == "__main__":
    main()
