"""Propose inverse witnesses for every finite scalar in the Psi-13 path."""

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
PREFIX = "SchoofPsi13Scalar"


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
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    three = ring.add_points(origin, two)
    four = ring.double(two)
    six = ring.double(three)
    seven = ring.add_points(three, four)
    values = {"Three": three[2], "Four": four[2],
              "Six": six[2], "Seven": seven[2]}
    modules = []
    for name, z in values.items():
        if name != "Seven" and z[0]:
            raise ArithmeticError(f"{name} has unexpected constant Z")
        value = z[1] if name != "Seven" else seven[2][0]
        if name == "Seven":
            if seven[2][1]:
                raise ArithmeticError("Seven Z has unexpected y factor")
        inverse = _polynomial_inverse_mod(value, modulus, FIELD)
        _, remainder = divide(multiply(value, inverse, FIELD), modulus, FIELD)
        if remainder != (1,):
            raise ArithmeticError(f"{name} Z is not invertible")
        module = f"{PREFIX}{name}ZUnit"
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
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block + 'moreLeanArgs = ["-M", "4096"]\n'
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated four proposed scalar Z inverse certificates")


if __name__ == "__main__":
    main()
