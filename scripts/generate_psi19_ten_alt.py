"""Propose untrusted arrays for the compact 2P + 8P tenth point.

The Python calculation is diagnostic, not a proof. The X-coordinate
certificate must be split into bounded Lean subproducts before use.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import add, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402

FIELD = 233970423115425145524320034830162017933
LEAN = ROOT / "lean"


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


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
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 1024 + (1,))
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    eight = ring.double(ring.double(two))
    ten = ring.add_points(two, eight)
    source_x = ten[0][0]
    assert ten[0][1] == ()
    def mul(left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
        return multiply(left, right, FIELD)
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    psi6 = array("SchoofPsi11SixData.lean", "coefficients")
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    psi9 = array("SchoofPsi17ClassicalData.lean", "psi9")
    psi10 = array("SchoofPsi17ClassicalData.lean", "psi10")
    psi11 = array("SchoofPsi11PublishedData.lean", "coefficients")
    psi_sq10 = mul(mul(psi10, psi10), psi2)
    nine_eleven = mul(psi9, psi11)
    phi10 = add(mul((0, 1), psi_sq10), negate(nine_eleven, FIELD), FIELD)
    factor = mul(mul(psi6, psi6), mul(mul(psi8, psi8),
                                       mul(psi2, mul(psi2, psi2))))
    assert source_x == mul(phi10, factor)
    assert len(phi10) == 101 and len(factor) == 102 and len(source_x) == 202
    data = f"""import SchoofPsi19TenAltZ

/-! Untrusted candidate arrays. Separate Lean modules check every use. -/
namespace Cryptopals.SchoofPsi19TenAltData

def psiSq10 : List Int := {lean_list(psi_sq10)}
def nineEleven : List Int := {lean_list(nine_eleven)}
def phi10 : List Int := {lean_list(phi10)}
def factor : List Int := {lean_list(factor)}
def sourceX : List Int := {lean_list(source_x)}

end Cryptopals.SchoofPsi19TenAltData
"""
    save(LEAN / "SchoofPsi19TenAltData.lean", data, args.check_lean)
    lake = LEAN / "lakefile.toml"
    content = lake.read_text(encoding="utf-8")
    for name in ("SchoofPsi19TenAltData",):
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            content += "\n" + block
    if not args.check_lean:
        lake.write_text(content, encoding="utf-8")
    print("Proposed 2P+8P X array and factorization; Lean X proof pending")


if __name__ == "__main__":
    main()
