"""Propose quotient inverses needed by the Psi-13 projective scan."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import (  # noqa: E402
    divide, division_polynomial, multiply,
)
from Python.Set8.schoof import _TorsionComponent, _polynomial_inverse_mod  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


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
    modulus = division_polynomial(13, -95051, 11279326, FIELD)
    ring = _TorsionComponent(FIELD, -95051, 11279326, modulus)
    first, second = ring.frobenius_points(FIELD)
    total = ring.add_points(first, second)
    h = ring.sub(second[0], first[0])
    if h[1] or total[2][1]:
        raise ArithmeticError("expected scalar quotient units")
    sources = {
        "Cubic": (11279326, -95051, 0, 1),
        "H": h[0],
        "TotalZ": total[2][0],
        "Psi7": division_polynomial(7, -95051, 11279326, FIELD),
    }
    modules = []
    for name, value in sources.items():
        inverse = _polynomial_inverse_mod(value, modulus, FIELD)
        _, remainder = divide(multiply(value, inverse, FIELD), modulus, FIELD)
        if remainder != (1,):
            raise ArithmeticError(f"{name} is not a quotient unit")
        module = f"SchoofPsi13Scan{name}Unit"
        content = (
            "import SchoofPsi13FastProof\n\n"
            f"namespace Cryptopals.{module}\n\n"
            f"def value : List Int := {lean_list(value)}\n"
            f"def inverse : List Int := {lean_list(inverse)}\n\n"
            "theorem checked :\n"
            "    Cryptopals.SchoofPsi13FastProof.mulMod value inverse = [1] := by\n"
            "  set_option maxRecDepth 8192 in\n"
            "  decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {module}")
            lake_content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(sources)} proposed Psi-13 quotient units")


if __name__ == "__main__":
    main()
