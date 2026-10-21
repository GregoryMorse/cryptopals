"""Check 2P, 3P, and 4P in the unreduced polynomial coordinate ring."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.schoof import _TorsionRing  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi13RawScalar"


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
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    three = ring.add_points(origin, two)
    four = ring.double(two)
    seven = ring.add_points(three, four)
    from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
    from Python.Set8.schoof import _TorsionComponent  # noqa: E402
    quotient = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(13, -95051, 11279326, FIELD),
    )
    qorigin = (quotient.x, quotient.y, quotient.one)
    qtwo = quotient.double(qorigin)
    qthree = quotient.add_points(qorigin, qtwo)
    qfour = quotient.double(qtwo)
    qseven = quotient.add_points(qthree, qfour)
    if (two, three, four) != (qtwo, qthree, qfour):
        raise ArithmeticError("low multiples differ between raw and quotient rings")
    if seven[0] != qseven[0] or seven[2] != qseven[2]:
        raise ArithmeticError("raw and quotient seventh X/Z differ")
    operations = {
        "Two": "sourceDouble curveA origin = two",
        "Three": "sourceAddDistinct origin two = three",
        "Four": "sourceDouble curveA two = four",
    }
    modules = []
    for name, proposition in operations.items():
        module = f"{PREFIX}{name}"
        content = (
            "import SchoofPsi13RawSource\n\n"
            f"namespace Cryptopals.{module}\n"
            "open Cryptopals.SchoofPsi13RawSource\n"
            f"open Cryptopals.SchoofPsi13ScalarData ({'two three four' if name != 'Two' else 'two'})\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {proposition} := by\n"
            "  apply Cryptopals.SchoofProjective.Point.ext <;>\n"
            "    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>\n"
            "    decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in ["SchoofPsi13RawSource", *modules]:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated three unreduced scalar operation checks")


if __name__ == "__main__":
    main()
