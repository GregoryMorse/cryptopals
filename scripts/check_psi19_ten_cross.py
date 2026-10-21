"""Explore a compact Ψ19 certificate for the actual 9P/10P X equality.

This diagnostic is not a formal proof. The goal is to identify a small
polynomial relation that Lean can check independently of this calculation.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import add, divide, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402

FIELD = 233970423115425145524320034830162017933


def degree(element: tuple[tuple[int, ...], tuple[int, ...]]) -> tuple[int, int]:
    return len(element[0]) - 1, len(element[1]) - 1


def main() -> None:
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 1600 + (1,))
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    four = ring.double(two)
    eight = ring.double(four)
    nine = ring.add_points(origin, eight)
    ten = ring.add_points(origin, nine)
    ten_alt = ring.add_points(two, eight)
    for label, point in (("9P", nine), ("10P (9+1)", ten),
                         ("10P (2+8)", ten_alt)):
        print(f"{label} degrees X,Y,Z: {[degree(part) for part in point]}")
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    psi9 = array("SchoofPsi17ClassicalData.lean", "psi9")
    psi10 = array("SchoofPsi17ClassicalData.lean", "psi10")
    psi11 = array("SchoofPsi11PublishedData.lean", "coefficients")
    def mul(left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
        return multiply(left, right, FIELD)
    psi_sq10 = mul(mul(psi10, psi10), psi2)
    phi10 = add(
        mul((0, 1), psi_sq10), negate(mul(psi11, psi9), FIELD), FIELD
    )
    factor_x, remainder_x = divide(ten_alt[0][0], phi10, FIELD)
    factor_z, remainder_z = divide(mul(ten_alt[2][0], ten_alt[2][0]), psi_sq10, FIELD)
    print(
        "2P+8P factor degrees:", len(factor_x) - 1, len(factor_z) - 1,
        "remainders:", len(remainder_x) - 1, len(remainder_z) - 1,
        "same factor:", factor_x == factor_z,
    )
    z_over_ten, z_ten_remainder = divide(ten_alt[2][0], psi10, FIELD)
    print("Z / Psi10 degree and remainder:", len(z_over_ten) - 1,
          len(z_ten_remainder) - 1)
    psi6 = array("SchoofPsi11SixData.lean", "coefficients")
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    x2 = two[0][0]
    x8 = eight[0][0]
    h = add(mul(x8, psi2), negate(mul(x2, mul(mul(psi8, psi8), psi2)), FIELD), FIELD)
    h_over_ten, h_ten_remainder = divide(h, psi10, FIELD)
    h_over_six_two, h_six_two_remainder = divide(h_over_ten, mul(psi6, psi2), FIELD)
    print("crossX / Psi10 degree, remainder:", len(h_over_ten) - 1,
          len(h_ten_remainder) - 1)
    print("crossX / (Psi10 Psi6 Psi2):", h_over_six_two,
          "remainder degree", len(h_six_two_remainder) - 1)
    q8 = array("SchoofPsi17EightXData.lean", "psi8SqPsi2")
    slope_y = add(
        eight[1][0],
        negate(mul(two[1][0], mul(mul(psi8, psi8), psi8)), FIELD),
        FIELD,
    )
    ten_six = mul(psi10, psi6)
    reduced = add(
        add(
            mul(psi2, mul(slope_y, slope_y)),
            mul(psi2, mul(mul(ten_six, ten_six), ten_six)),
            FIELD,
        ),
        negate(
            mul((2,), mul(mul(x2, q8), mul(ten_six, ten_six))),
            FIELD,
        ),
        FIELD,
    )
    reduced_target = mul(phi10, mul(mul(psi6, psi6), q8))
    print(
        "reduced X identity:", reduced == reduced_target,
        "degrees:", len(reduced) - 1, len(reduced_target) - 1,
    )
    cross = ring.sub(
        ring.mul(nine[0], ring.mul(ten[2], ten[2])),
        ring.mul(ten[0], ring.mul(nine[2], nine[2])),
    )
    print("X cross-product degrees:", degree(cross))
    psi19 = array("SchoofPsi19ClassicalData.lean", "psi19")
    for index, part in enumerate(cross):
        quotient, remainder = divide(part, psi19, FIELD)
        print(
            f"component {index}: quotient degree {len(quotient) - 1}, "
            f"remainder degree {len(remainder) - 1}, zero={not remainder}"
        )


if __name__ == "__main__":
    main()
