"""Diagnostic for the remaining, as-yet-unproved 9P X identity.

This Python equality is a candidate Lean theorem, not a proof certificate.
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import add, divide, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402

FIELD = 233970423115425145524320034830162017933


def mul(left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
    return multiply(left, right, FIELD)


def main() -> None:
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    eight = ring.double(ring.double(ring.double(origin)))
    nine = ring.add_points(origin, eight)
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    psi7 = array("SchoofPsi7PublishedData.lean", "coefficients")
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    psi9 = array("SchoofPsi17ClassicalData.lean", "psi9")
    psi10 = array("SchoofPsi17ClassicalData.lean", "psi10")
    phi9 = add(mul((0, 1), mul(psi9, psi9)),
               negate(mul(mul(psi10, psi8), psi2), FIELD), FIELD)
    projective_factor = mul(psi2, mul(mul(psi7, psi7), mul(psi8, psi8)))
    expected = mul(phi9, projective_factor)
    assert nine[0][1] == () and nine[0][0] == expected
    assert nine[1][1] == () and nine[2][0] == ()
    cubic = (11279326, -95051, 0, 1)
    z8y = eight[2][1]
    y_times_z8_cubed = mul(mul(mul(z8y, z8y), z8y), mul(cubic, cubic))
    r = add(eight[1][0], negate(y_times_z8_cubed, FIELD), FIELD)
    quotient, remainder = divide(r, psi7, FIELD)
    assert not remainder and mul(psi7, quotient) == r
    psi_sq8 = mul(mul(psi8, psi8), psi2)
    psi9_squared = mul(psi9, psi9)
    reduced_left = add(
        add(mul(quotient, quotient), mul(psi7, mul(psi9_squared, psi9)), FIELD),
        negate(mul((2,), mul((0, 1), mul(psi_sq8, psi9_squared))), FIELD),
        FIELD,
    )
    assert reduced_left == mul(phi9, psi_sq8)
    print("Untrusted diagnostic: raw 9P X = Phi9 * Psi2Sq * Psi7^2 * Psi8^2")
    print(f"raw X degree = {len(nine[0][0]) - 1}; "
          f"factor degree = {len(projective_factor) - 1}")
    print(f"The addition r factor is Psi7 * T, with degree(T) = "
          f"{len(quotient) - 1}; reduced identity degree = "
          f"{len(reduced_left) - 1}")


if __name__ == "__main__":
    main()
