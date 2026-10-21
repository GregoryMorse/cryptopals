"""Challenge 60: recover a scalar through twist confinement and kangaroo.

An x-only transcript identifies a sign class within one group.  The base and
twist groups have different orders; their combined transcripts select the
unique scalar in the base-subgroup range.
"""

from dataclasses import dataclass
from functools import cache
from hmac import compare_digest
from itertools import count, product
from math import isqrt, prod

from Python.Set8.elliptic_curve import (
    BASE_ORDER,
    BASE_POINT,
    CURVE_ORDER,
    FIELD,
    MONTGOMERY,
    WEIERSTRASS,
    Point,
    WeierstrassCurve,
    legendre,
    tonelli_shanks,
)
from Python.Set8.number_theory import (
    crt,
    pollard_kangaroo,
    small_prime_factors,
)
from Python.Set8.protocol import encode_integer, mac

TWIST_ORDER = 2 * FIELD + 2 - CURVE_ORDER
TWIST_FACTORS = tuple(
    factor for factor in small_prime_factors(TWIST_ORDER, (1 << 24) - 1) if factor > 2
)
ATTACK_MODULUS = prod(TWIST_FACTORS)
ALICE_SECRET = 21483256643308447154063720556140949517

_NONRESIDUE = next(value for value in count(2) if legendre(value, FIELD) == -1)
_INVERSE_NONRESIDUE = pow(_NONRESIDUE, -1, FIELD)
TWIST_CURVE = WeierstrassCurve(
    FIELD,
    WEIERSTRASS.a * _NONRESIDUE**2 % FIELD,
    WEIERSTRASS.b * _NONRESIDUE**3 % FIELD,
)


class XOnlyVictim:
    def __init__(self, secret: int, *, manual_mac: bool = False) -> None:
        self.__secret = secret
        self.manual_mac = manual_mac

    def exchange(self, peer_u: int) -> bytes:
        shared = MONTGOMERY.ladder(peer_u, self.__secret)
        return mac(
            encode_integer(shared, manual=self.manual_mac), manual=self.manual_mac
        )


def _tag(shared: int, *, manual_mac: bool = False) -> bytes:
    return mac(encode_integer(shared, manual=manual_mac), manual=manual_mac)


def _twist_point(u: int) -> Point:
    if MONTGOMERY.is_curve_coordinate(u):
        raise ValueError("coordinate lies on the base curve")
    x = _NONRESIDUE * (u + 178) % FIELD
    point = TWIST_CURVE.point_from_x(x)
    if point is None:
        raise ArithmeticError("quadratic twist coordinate has no lift")
    return point


def _twist_u(point: Point) -> int:
    return 0 if point is None else (point[0] * _INVERSE_NONRESIDUE - 178) % FIELD


@dataclass(frozen=True, slots=True)
class _Jacobian:
    """Twist point with affine coordinates X/Z², Y/Z³; Z=0 is infinity."""

    x: int = 0
    y: int = 1
    z: int = 0


def _jacobian_double(point: _Jacobian, *, a: int = TWIST_CURVE.a) -> _Jacobian:
    if not point.z or not point.y:
        return _Jacobian()
    xx = point.x * point.x % FIELD
    yy = point.y * point.y % FIELD
    yyyy = yy * yy % FIELD
    s = 4 * point.x * yy % FIELD
    zz = point.z * point.z % FIELD
    m = (3 * xx + a * zz * zz) % FIELD
    x = (m * m - 2 * s) % FIELD
    return _Jacobian(
        x,
        (m * (s - x) - 8 * yyyy) % FIELD,
        2 * point.y * point.z % FIELD,
    )


def _jacobian_add_fixed(
    left: _Jacobian, right: Point, *, a: int = TWIST_CURVE.a
) -> _Jacobian:
    if right is None:
        return left
    if not left.z:
        return _Jacobian(*right, 1)
    zz = left.z * left.z % FIELD
    u = right[0] * zz % FIELD
    s = right[1] * left.z * zz % FIELD
    h = (u - left.x) % FIELD
    r = (s - left.y) % FIELD
    if not h:
        return _jacobian_double(left, a=a) if not r else _Jacobian()
    hh = h * h % FIELD
    hhh = h * hh % FIELD
    v = left.x * hh % FIELD
    x = (r * r - hhh - 2 * v) % FIELD
    return _Jacobian(
        x,
        (r * (v - x) - left.y * hhh) % FIELD,
        left.z * h % FIELD,
    )


def _batch_z_inverses(points: list[_Jacobian]) -> list[int]:
    """Invert all nonzero projective denominators with one field inversion."""
    prefixes: list[int] = []
    product = 1
    for point in points:
        prefixes.append(product)
        if point.z:
            product = product * point.z % FIELD
    inverse = pow(product, -1, FIELD)
    inverses = [0] * len(points)
    for index in range(len(points) - 1, -1, -1):
        point = points[index]
        if not point.z:
            continue
        inverses[index] = inverse * prefixes[index] % FIELD
        inverse = inverse * point.z % FIELD
    return inverses


def _batch_twist_u(points: list[_Jacobian]) -> list[int]:
    """Decode one Jacobian twist window with a single field inversion."""
    shared = [0] * len(points)
    for index, (point, z_inverse) in enumerate(
        zip(points, _batch_z_inverses(points), strict=True)
    ):
        if z_inverse:
            x = point.x * z_inverse * z_inverse % FIELD
            shared[index] = (x * _INVERSE_NONRESIDUE - 178) % FIELD
    return shared


def _batch_affine(points: list[_Jacobian]) -> list[Point]:
    """Decode base-curve points for baby and giant dictionary lookups."""
    decoded: list[Point] = []
    for point, z_inverse in zip(points, _batch_z_inverses(points), strict=True):
        if not z_inverse:
            decoded.append(None)
            continue
        z_squared = z_inverse * z_inverse % FIELD
        decoded.append(
            (
                point.x * z_squared % FIELD,
                point.y * z_squared * z_inverse % FIELD,
            )
        )
    return decoded


@cache
def exact_twist_coordinate(order: int, *, start: int = 2) -> int:
    if order <= 1 or TWIST_ORDER % order:
        raise ValueError("order must be a nontrivial divisor of the twist order")
    factors = small_prime_factors(order, (1 << 24) - 1)
    unfactored = order
    for factor in factors:
        while unfactored % factor == 0:
            unfactored //= factor
    if unfactored != 1:
        raise ValueError("exact-order verification requires complete prime factors")
    for offset in range(FIELD):
        u = (start + offset) % FIELD
        if u == 0 or MONTGOMERY.is_curve_coordinate(u):
            continue
        projected = MONTGOMERY.ladder(u, TWIST_ORDER // order)
        if (
            projected
            and MONTGOMERY.ladder(projected, order) == 0
            and all(
                MONTGOMERY.ladder(projected, order // factor) != 0
                for factor in factors
            )
        ):
            return projected
    raise ArithmeticError("no exact-order twist coordinate exists in the field")


def recover_unsigned_residue(victim: XOnlyVictim, u: int, order: int) -> int:
    """Walk actual twist points; compare only the victim's MAC responses."""
    expected = victim.exchange(u)
    generator = _twist_point(u)
    if generator is None:
        raise ArithmeticError("off-curve coordinate has no twist lift")
    current = _Jacobian()
    batch_size = 4096
    last = order // 2
    for start in range(0, last + 1, batch_size):
        size = min(batch_size, last - start + 1)
        points: list[_Jacobian] = []
        for _ in range(size):
            points.append(current)
            current = _jacobian_add_fixed(current, generator)
        for index, shared in enumerate(_batch_twist_u(points)):
            if compare_digest(expected, _tag(shared, manual_mac=victim.manual_mac)):
                residue = start + index
                if MONTGOMERY.ladder(u, residue) != shared:
                    raise ArithmeticError("twist group and ladder disagree")
                return residue
    raise RuntimeError("twist oracle did not reveal an unsigned residue")


def signed_crt_candidates(unsigned: tuple[int, ...]) -> tuple[int, ...]:
    candidates = {
        crt(
            (
                value if sign else (-value) % modulus
                for value, modulus, sign in zip(
                    unsigned, TWIST_FACTORS, signs, strict=True
                )
            ),
            TWIST_FACTORS,
        )[0]
        for signs in product((False, True), repeat=len(TWIST_FACTORS))
    }
    return tuple(sorted(candidates))


def narrow_global_sign(
    victim: XOnlyVictim, candidates: tuple[int, ...]
) -> tuple[int, ...]:
    """Use one combined-order query to collapse independent signs to ±d."""
    u = exact_twist_coordinate(ATTACK_MODULUS, start=1000)
    expected = victim.exchange(u)
    survivors = tuple(
        value
        for value in candidates
        if compare_digest(
            expected, _tag(MONTGOMERY.ladder(u, value), manual_mac=victim.manual_mac)
        )
    )
    if survivors == (0,):
        return survivors
    if len(survivors) != 2 or sum(survivors) != ATTACK_MODULUS:
        raise RuntimeError("extra query failed to isolate the global sign pair")
    return survivors


def _ec_kangaroo(base: Point, target: Point, upper: int) -> int:
    if base is None or target is None:
        raise ValueError("kangaroo endpoints must be finite")
    return pollard_kangaroo(
        lambda left, right: WEIERSTRASS.add(left, right),
        lambda point, scalar: WEIERSTRASS.scale(point, scalar),
        None,
        base,
        target,
        0,
        upper,
        jump_bits=23,
        runway=1,
        wild_step_factor=4,
        partition=lambda point: 0 if point is None else point[0],
    )


def _ec_baby_step_giant_step(base: Point, target: Point, upper: int) -> int:
    """Complete the interval deterministically with batched projective walks."""
    if base is None or upper < 0:
        raise ValueError("finite base and nonnegative bound required")
    width = isqrt(upper) + 1
    batch_size = 4096
    babies: dict[Point, int] = {}
    current = _Jacobian()
    for start in range(0, width, batch_size):
        points: list[_Jacobian] = []
        for _ in range(min(batch_size, width - start)):
            points.append(current)
            current = _jacobian_add_fixed(current, base, a=WEIERSTRASS.a)
        for offset, point in enumerate(_batch_affine(points)):
            exponent = start + offset
            if point in babies:
                direct = babies.get(target)
                if (
                    direct is not None
                    and WEIERSTRASS.scale(base, direct, validate=False) == target
                ):
                    return direct
                raise ValueError("target is outside the generated subgroup")
            babies[point] = exponent

    stride = WEIERSTRASS.negate(WEIERSTRASS.scale(base, width, validate=False))
    current = _Jacobian() if target is None else _Jacobian(*target, 1)
    for start in range(0, width, batch_size):
        points = []
        for _ in range(min(batch_size, width - start)):
            points.append(current)
            current = _jacobian_add_fixed(current, stride, a=WEIERSTRASS.a)
        for offset, point in enumerate(_batch_affine(points)):
            baby = babies.get(point)
            if baby is None:
                continue
            candidate = (start + offset) * width + baby
            if (
                candidate <= upper
                and WEIERSTRASS.scale(base, candidate, validate=False) == target
            ):
                return candidate
    raise ValueError("target is outside the stated interval")


def complete_with_kangaroo(public_u: int, residues: tuple[int, ...]) -> int:
    """Complete a signed residue; use deterministic BSGS if kangaroo escapes."""
    x = (public_u + 178) % FIELD
    y = tonelli_shanks(x**3 + WEIERSTRASS.a * x + WEIERSTRASS.b, FIELD)
    if y is None:
        raise ArithmeticError("base-subgroup public coordinate is off curve")
    public_point: Point = (x, y)
    reduced_base = WEIERSTRASS.scale(BASE_POINT, ATTACK_MODULUS)
    for lift in (public_point, WEIERSTRASS.negate(public_point)):
        for residue in residues:
            residue_point = WEIERSTRASS.scale(BASE_POINT, residue)
            target = WEIERSTRASS.add(lift, WEIERSTRASS.negate(residue_point))
            if target is None:
                if MONTGOMERY.ladder(4, residue) == public_u:
                    return residue
                continue
            if target == reduced_base:
                one_step = residue + ATTACK_MODULUS
                if MONTGOMERY.ladder(4, one_step) == public_u:
                    return one_step
            upper = (BASE_ORDER - 1 - residue) // ATTACK_MODULUS
            try:
                quotient = _ec_kangaroo(reduced_base, target, upper)
                candidate = residue + quotient * ATTACK_MODULUS
                if MONTGOMERY.ladder(4, candidate) == public_u:
                    return candidate
            except RuntimeError:
                pass
            try:
                quotient = _ec_baby_step_giant_step(reduced_base, target, upper)
            except ValueError:
                continue
            candidate = residue + quotient * ATTACK_MODULUS
            if MONTGOMERY.ladder(4, candidate) == public_u:
                return candidate
    raise RuntimeError("neither signed residue completed to the public key")


@dataclass(frozen=True)
class TwistResult:
    twist_order: int
    partial_candidates: tuple[int, ...]
    recovered_class: tuple[int, int]
    recovered: int
    actual_secret: int
    public_u: int


@cache
def solve(secret: int = ALICE_SECRET) -> TwistResult:
    if not 1 <= secret < BASE_ORDER:
        raise ValueError("secret must be a base-subgroup scalar")
    victim = XOnlyVictim(secret)
    unsigned = tuple(
        recover_unsigned_residue(victim, exact_twist_coordinate(order), order)
        for order in TWIST_FACTORS
    )
    partial = narrow_global_sign(victim, signed_crt_candidates(unsigned))
    public_u = MONTGOMERY.ladder(4, secret)
    representative = complete_with_kangaroo(public_u, partial)
    recovered_class = tuple(sorted((representative, BASE_ORDER - representative)))
    combined_u = exact_twist_coordinate(ATTACK_MODULUS, start=1000)
    expected = victim.exchange(combined_u)
    survivors = tuple(
        value
        for value in recovered_class
        if compare_digest(
            expected,
            _tag(MONTGOMERY.ladder(combined_u, value), manual_mac=victim.manual_mac),
        )
    )
    if len(survivors) != 1:
        raise ArithmeticError("base and twist transcripts did not identify one scalar")
    return TwistResult(
        TWIST_ORDER, partial, recovered_class, survivors[0], secret, public_u
    )


def challenge60() -> bool:
    result = solve()
    return (
        result.twist_order + CURVE_ORDER == 2 * FIELD + 2
        and MONTGOMERY.ladder(4, BASE_ORDER) == 0
        and result.recovered == result.actual_secret
        and len(result.recovered_class) == 2
        and all(
            MONTGOMERY.ladder(4, value) == result.public_u
            for value in result.recovered_class
        )
    )


def main() -> None:
    result = solve()
    print(f"Twist order: {result.twist_order}")
    print(
        f"Residues after sign narrowing modulo {ATTACK_MODULUS}: "
        f"{result.partial_candidates}"
    )
    print(f"Base-coordinate sign class: {result.recovered_class}")
    print(f"Scalar selected by independent twist transcript: {result.recovered}")


if __name__ == "__main__":
    main()
