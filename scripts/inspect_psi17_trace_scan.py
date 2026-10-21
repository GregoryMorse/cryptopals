"""Diagnose exceptional branches of the full Psi-17 projective trace scan.

This script proposes data only; its output is not a Lean certificate.
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial, gcd  # noqa: E402
from Python.Set8.schoof import _TorsionComponent, _TorsionRing  # noqa: E402

FIELD = 233970423115425145524320034830162017933


def main() -> None:
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(17, -95051, 11279326, FIELD),
    )
    origin = (ring.x, ring.y, ring.one)
    first, second = ring.frobenius_points(FIELD)
    # Raw projective operations can expose zero-divisor branches. Report
    # them instead of silently interpreting a field-only formula globally.
    ten = _TorsionRing.scale_point(ring, origin, 10)
    thirteen = _TorsionRing.scale_point(ring, first, 13)
    left = _TorsionRing.add_points(ring, second, ten)
    same = _TorsionRing.same_point(ring, left, thirteen)
    modulus = ring.polys.modulus
    print("trace 13 full-ring projective equality:", same)
    for name, point in (("[10]P", ten), ("[13]pi(P)", thirteen),
                        ("pi²(P)+[10]P", left)):
        z = point[2]
        norm = ring._norm(z)
        factor = gcd(norm, modulus, FIELD)
        print(name, "Z unit:", factor == (1,),
              "gcd degree:", len(factor) - 1,
              "constant/times-y lengths:", len(z[0]), len(z[1]))


if __name__ == "__main__":
    main()
