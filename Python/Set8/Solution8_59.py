"""Challenge 59: ECDH invalid-curve key recovery with explicit actors."""

from dataclasses import dataclass
from functools import cache
from itertools import count
from math import prod

from Python.Set8.elliptic_curve import (
    BASE_ORDER,
    BASE_POINT,
    CURVE_ORDER,
    FIELD,
    WEIERSTRASS,
    Point,
    WeierstrassCurve,
)
from Python.Set8.number_theory import crt
from Python.Set8.order_certificate import OrderCertificate, certify_curve_order
from Python.Set8.protocol import InvalidCurveVictim, encode_point, tag_matches
from Python.Set8.schoof import PointCountCertificate, count_points_schoof
from Python.Set8.sea import SeaCount, count_points_sea, verify_certified_count

INVALID_CURVES = (
    (210, 233970423115425145550826547352470124412),
    (504, 233970423115425145544350131142039591210),
    (727, 233970423115425145545378039958152057148),
)
# Pairwise-coprime factors, each attached to a curve whose stated group order
# it divides.  Stop once their product uniquely covers a base scalar.
SUBGROUPS = (
    (210, INVALID_CURVES[0][1], 3),
    (210, INVALID_CURVES[0][1], 11),
    (210, INVALID_CURVES[0][1], 23),
    (210, INVALID_CURVES[0][1], 31),
    (210, INVALID_CURVES[0][1], 89),
    (210, INVALID_CURVES[0][1], 4999),
    (210, INVALID_CURVES[0][1], 28411),
    (210, INVALID_CURVES[0][1], 45361),
    (504, INVALID_CURVES[1][1], 5),
    (504, INVALID_CURVES[1][1], 7),
    (504, INVALID_CURVES[1][1], 61),
    (504, INVALID_CURVES[1][1], 12157),
    (504, INVALID_CURVES[1][1], 34693),
    (727, INVALID_CURVES[2][1], 37),
    (727, INVALID_CURVES[2][1], 67),
    (727, INVALID_CURVES[2][1], 607),
    (727, INVALID_CURVES[2][1], 1979),
)
ALICE_SECRET = 21483256643308447154063720556140949517


def count_curve_order(curve: WeierstrassCurve) -> PointCountCertificate:
    """Challenge 59 bonus: independent Schoof point count from curve inputs.

    The published 128-bit curves are expensive in pure Python.  Call this
    explicitly when a point-count certificate is wanted; the invalid-curve
    attack keeps its advertised published orders as protocol parameters.
    """
    return count_points_schoof(curve.a, curve.b, curve.prime)


def count_curve_order_sea(curve: WeierstrassCurve) -> SeaCount:
    """Count from the curve itself with certified Schoof-Elkies-Atkin."""
    return count_points_sea(curve.a, curve.b, curve.prime)


@cache
def published_order_certificates() -> tuple[OrderCertificate, ...]:
    """Independently certify the base and three invalid 128-bit curve orders."""
    curves = ((WEIERSTRASS, CURVE_ORDER),) + tuple(
        (WeierstrassCurve(FIELD, WEIERSTRASS.a, b), order)
        for b, order in INVALID_CURVES
    )
    return tuple(certify_curve_order(curve, order) for curve, order in curves)


def exact_order_point(curve: WeierstrassCurve, group_order: int, order: int) -> Point:
    if group_order % order:
        raise ValueError("subgroup order does not divide the curve order")
    for x in count(2):
        point = curve.point_from_x(x)
        if point is None:
            continue
        projected = curve.scale(point, group_order // order)
        if projected is not None and curve.scale(projected, order) is None:
            return projected
    raise AssertionError("unreachable")


def recover_residue(
    victim: InvalidCurveVictim,
    point: Point,
    order: int,
    arithmetic: WeierstrassCurve,
) -> int:
    packet = victim.exchange(point)
    shared: Point = None
    for residue in range(order):
        if tag_matches(packet, encode_point(shared)):
            return residue
        shared = arithmetic.add(shared, point, validate=False)
    raise RuntimeError("point does not expose a residue of the claimed order")


@dataclass(frozen=True)
class InvalidCurveResult:
    shared_handshake: Point
    recovered: int
    secret: int
    modulus_product: int
    subgroup_count: int


def solve(secret: int = ALICE_SECRET) -> InvalidCurveResult:
    if not 1 <= secret < BASE_ORDER:
        raise ValueError("secret must be a base-subgroup scalar")
    bob_secret = 7012345678901234567890123456789012345
    alice_public = WEIERSTRASS.scale(BASE_POINT, secret)
    bob_public = WEIERSTRASS.scale(BASE_POINT, bob_secret)
    alice_shared = WEIERSTRASS.scale(bob_public, secret)
    bob_shared = WEIERSTRASS.scale(alice_public, bob_secret)
    if alice_shared != bob_shared:
        raise ArithmeticError("ECDH handshake invariant failed")

    victim = InvalidCurveVictim(secret, WEIERSTRASS)
    residues: list[int] = []
    moduli: list[int] = []
    for b, group_order, order in SUBGROUPS:
        attack_curve = WeierstrassCurve(FIELD, WEIERSTRASS.a, b)
        point = exact_order_point(attack_curve, group_order, order)
        # The vulnerable endpoint applies formulas containing a but never b.
        residues.append(recover_residue(victim, point, order, attack_curve))
        moduli.append(order)
        if prod(moduli) > BASE_ORDER:
            break
    recovered, modulus_product = crt(residues, moduli)
    return InvalidCurveResult(
        alice_shared, recovered, secret, modulus_product, len(moduli)
    )


def challenge59() -> bool:
    result = solve()
    certificates = published_order_certificates()
    small_curve = WeierstrassCurve(1009, 2, 3)
    schoof_count = count_curve_order(small_curve)
    sea_count = count_curve_order_sea(small_curve)
    return (
        len(certificates) == 4
        and all(
            certificate.guaranteed_point_order > certificate.hasse_interval_width_bound
            for certificate in certificates
        )
        and certificates[0].order == CURVE_ORDER
        and schoof_count.order == sea_count.order == 1068
        and sea_count.schoof_cross_checks == len(sea_count.observations) > 0
        and verify_certified_count(sea_count)
        and WEIERSTRASS.contains(BASE_POINT)
        and WEIERSTRASS.scale(BASE_POINT, BASE_ORDER) is None
        and result.shared_handshake is not None
        and result.modulus_product > BASE_ORDER
        and result.recovered == result.secret
    )


def main() -> None:
    result = solve()
    certificates = published_order_certificates()
    print(f"ECDH handshake shared point: {result.shared_handshake}")
    print(
        f"Recovered secret from {result.subgroup_count} invalid subgroups: "
        f"{result.recovered}"
    )
    for certificate in certificates:
        print(
            f"Certified curve order for b={certificate.b}: {certificate.order}; "
            f"witness order at least {certificate.guaranteed_point_order}"
        )


if __name__ == "__main__":
    main()
