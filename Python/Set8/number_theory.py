"""Small, explicit number-theory tools used by the Set 8 attacks.

The manual routes use visible integer arithmetic, Newton roots and modular
square-and-multiply. Efficient ``pow``, gcd and integer-root alternatives
remain available beside the manual CRT, finite-group and digit-lifting routes.
"""

from collections.abc import Callable, Iterable
from math import gcd, isqrt
from typing import TypeVar

Element = TypeVar("Element")


def integer_sqrt_manual(value: int) -> int:
    """Newton's floor square root, using integer arithmetic alone."""
    if value < 0:
        raise ValueError("square root requires a nonnegative integer")
    if value < 2:
        return value
    estimate = value
    while True:
        next_estimate = (estimate + value // estimate) // 2
        if next_estimate >= estimate:
            return estimate
        estimate = next_estimate


def pow_mod_manual(base: int, exponent: int, modulus: int) -> int:
    """Square-and-multiply route corresponding to Lean's ``powMod``."""
    if exponent < 0 or modulus <= 0:
        raise ValueError("expected a nonnegative exponent and positive modulus")
    result = 1 % modulus
    base %= modulus
    while exponent:
        if exponent & 1:
            result = result * base % modulus
        base = base * base % modulus
        exponent >>= 1
    return result


def inverse(value: int, modulus: int) -> int:
    if modulus <= 1:
        raise ValueError("modulus must exceed one")
    value %= modulus
    old_r, r = value, modulus
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("value is not invertible")
    return old_s % modulus


def gcd_manual(left: int, right: int) -> int:
    """Euclid's remainder loop, retained beside the native gcd reference."""
    left, right = abs(left), abs(right)
    while right:
        left, right = right, left % right
    return left


def crt(
    residues: Iterable[int], moduli: Iterable[int], *, manual: bool = False
) -> tuple[int, int]:
    """Generalized CRT, returning the least solution and its period."""
    x, period = 0, 1
    pairs = list(zip(residues, moduli, strict=True))
    if not pairs:
        raise ValueError("CRT needs at least one congruence")
    for residue, modulus in pairs:
        if modulus <= 0:
            raise ValueError("CRT moduli must be positive")
        common = gcd_manual(period, modulus) if manual else gcd(period, modulus)
        difference = residue - x
        if difference % common:
            raise ValueError("inconsistent congruences")
        reduced = modulus // common
        if reduced == 1:
            # This congruence is already implied by the accumulated period.
            continue
        step = (difference // common) * inverse(period // common, reduced)
        x += period * (step % reduced)
        period *= reduced
        x %= period
    return x, period


def small_prime_factors(value: int, limit: int) -> tuple[int, ...]:
    """Return distinct prime factors below ``limit`` and remove their powers."""
    if value < 1 or limit < 2:
        raise ValueError("invalid factorization range")
    factors: list[int] = []
    candidate = 2
    while candidate <= limit and candidate * candidate <= value:
        if value % candidate == 0:
            factors.append(candidate)
            while value % candidate == 0:
                value //= candidate
        candidate = 3 if candidate == 2 else candidate + 2
    if 1 < value <= limit:
        factors.append(value)
    return tuple(factors)


def is_prime_trial(value: int) -> bool:
    """Decide small-factor primality by exhaustive integer trial division."""
    if value < 2:
        return False
    divisor = 2
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 1
    return True


def exact_order_element(
    modulus: int,
    group_order: int,
    order: int,
    candidates: Iterable[int],
    *,
    power: Callable[[int, int, int], int] = pow,
) -> int:
    """Project a candidate into, and verify it generates, a prime-order group."""
    if group_order % order:
        raise ValueError("requested order must divide the group order")
    for candidate in candidates:
        element = power(candidate % modulus, group_order // order, modulus)
        if element != 1 and power(element, order, modulus) == 1:
            return element
    raise ValueError("candidate stream contained no exact-order element")


def small_discrete_log(base: int, target: int, order: int, modulus: int) -> int:
    value = 1
    for exponent in range(order):
        if value == target:
            return exponent
        value = value * base % modulus
    raise ValueError("target is outside the stated subgroup")


def baby_step_giant_step(
    base: int, target: int, order: int, modulus: int, *, manual: bool = False
) -> int:
    """Shanks' O(sqrt(order))-time and -space discrete logarithm."""
    if order < 1:
        raise ValueError("order must be positive")
    root = integer_sqrt_manual(order) if manual else isqrt(order)
    width = root + (root * root < order)
    table: dict[int, int] = {}
    value = 1
    for exponent in range(width):
        table.setdefault(value, exponent)
        value = value * base % modulus
    power = pow_mod_manual if manual else pow
    stride = power(base, width, modulus)
    giant_factor = inverse(stride, modulus) if manual else pow(stride, -1, modulus)
    value = target % modulus
    for giant in range(width + 1):
        if value in table:
            result = giant * width + table[value]
            if result < order and power(base, result, modulus) == target % modulus:
                return result
        value = value * giant_factor % modulus
    raise ValueError("discrete logarithm does not exist in the stated subgroup")


def bounded_baby_step_giant_step(
    combine: Callable[[Element, Element], Element],
    scale: Callable[[Element, int], Element],
    negate: Callable[[Element], Element],
    identity: Element,
    base: Element,
    target: Element,
    upper: int,
) -> int:
    """Deterministically find ``n`` in ``[0, upper]`` with ``n·base = target``.

    The baby table includes the identity. A repeated baby point means the
    complete cyclic subgroup has already been enumerated, so no giant walk is
    needed in that case. Every returned exponent is checked independently.
    """
    if upper < 0:
        raise ValueError("upper bound must be nonnegative")
    width = isqrt(upper) + 1
    babies: dict[Element, int] = {}
    point = identity
    for exponent in range(width):
        if point in babies:
            direct = babies.get(target)
            if direct is not None and scale(base, direct) == target:
                return direct
            raise ValueError("target is outside the generated subgroup")
        babies[point] = exponent
        point = combine(point, base)

    stride = negate(scale(base, width))
    giant = target
    for index in range(width):
        baby = babies.get(giant)
        if baby is not None:
            candidate = index * width + baby
            if candidate <= upper and scale(base, candidate) == target:
                return candidate
        giant = combine(giant, stride)
    raise ValueError("target is outside the stated interval")


def bounded_multiplicative_log(
    base: int,
    target: int,
    modulus: int,
    upper: int,
    *,
    power: Callable[[int, int, int], int] = pow,
) -> int:
    """Complete bounded logarithm in a multiplicative residue group."""
    if modulus <= 1 or gcd(base, modulus) != 1:
        raise ValueError("base must be a unit modulo the modulus")
    return bounded_baby_step_giant_step(
        lambda left, right: left * right % modulus,
        lambda point, scalar: power(point, scalar, modulus),
        lambda point: inverse(point, modulus),
        1,
        base % modulus,
        target % modulus,
        upper,
    )


def pohlig_hellman_squarefree(
    base: int,
    target: int,
    prime: int,
    factors: Iterable[int],
    *,
    manual: bool = False,
) -> int:
    """Discrete log for a known square-free factorization of ``prime - 1``."""
    factor_tuple = tuple(factors)
    if prod_int(factor_tuple) != prime - 1:
        raise ValueError("factors must be the complete square-free factorization")
    power = pow_mod_manual if manual else pow
    residues = []
    for factor in factor_tuple:
        exponent = (prime - 1) // factor
        residues.append(
            baby_step_giant_step(
                power(base, exponent, prime),
                power(target, exponent, prime),
                factor,
                prime,
                manual=manual,
            )
        )
    result, period = crt(residues, factor_tuple, manual=manual)
    if period != prime - 1 or power(base, result, prime) != target % prime:
        raise ArithmeticError("Pohlig-Hellman reconstruction failed")
    return result


def prime_power_log(
    base: int,
    target: int,
    modulus: int,
    order: int,
    radix: int,
    exponent: int,
    *,
    manual: bool = False,
) -> int:
    """Lift an exponent modulo ``radix**exponent`` in a known-order group.

    The radix may be composite; prime radices give Pohlig--Hellman. The
    supplied order must be exact for completeness. Every return verifies
    the projected group equation even when that input promise is wrong.
    """
    if modulus <= 1 or order <= 0 or radix < 2 or exponent < 0:
        raise ValueError("invalid prime-power logarithm domain")
    base, target = base % modulus, target % modulus
    divisor = gcd_manual if manual else gcd
    if divisor(base, modulus) != 1 or divisor(target, modulus) != 1:
        raise ValueError("logarithm requires group units")
    prime_power = 1
    for _ in range(exponent):
        prime_power *= radix
    if order % prime_power:
        raise ValueError("prime power must divide the group order")
    power = pow_mod_manual if manual else pow
    gamma = power(base, order // radix, modulus)
    residue, place = 0, 1
    for _ in range(exponent):
        next_place = place * radix
        corrected = target * inverse(power(base, residue, modulus), modulus) % modulus
        projected = power(corrected, order // next_place, modulus)
        digit = baby_step_giant_step(gamma, projected, radix, modulus, manual=manual)
        residue += digit * place
        place = next_place
    cofactor = order // prime_power
    if not 0 <= residue < prime_power or power(
        power(base, cofactor, modulus), residue, modulus
    ) != power(target, cofactor, modulus):
        raise ArithmeticError("prime-power reconstruction failed")
    return residue


def pohlig_hellman(
    base: int,
    target: int,
    modulus: int,
    order: int,
    factors: Iterable[tuple[int, int]],
    *,
    manual: bool = False,
) -> int:
    """General digit lifting plus manual CRT, with an explicit exact order.

    Positive prime powers normally form the factorization. Redundant or
    overlapping radix powers are supported when their LCM is ``order``.
    The efficient power/gcd routes remain beside the manual proof route.
    """
    if modulus <= 1 or order <= 0:
        raise ValueError("invalid finite-group logarithm domain")
    base, target = base % modulus, target % modulus
    divisor = gcd_manual if manual else gcd
    if divisor(base, modulus) != 1 or divisor(target, modulus) != 1:
        raise ValueError("logarithm requires group units")
    if order == 1:
        if target != 1:
            raise ValueError("target is outside the trivial subgroup")
        return 0
    factor_tuple = tuple(factors)
    moduli: list[int] = []
    period = 1
    for radix, exponent in factor_tuple:
        if radix < 2 or exponent < 0:
            raise ValueError("invalid radix power")
        prime_power = 1
        for _ in range(exponent):
            prime_power *= radix
        moduli.append(prime_power)
        period = period // divisor(period, prime_power) * prime_power
    if period != order:
        raise ValueError("radix powers must cover the complete group order")
    residues = [
        prime_power_log(base, target, modulus, order, radix, exponent, manual=manual)
        for radix, exponent in factor_tuple
    ]
    result, recovered_period = crt(residues, moduli, manual=manual)
    power = pow_mod_manual if manual else pow
    if recovered_period != order or power(base, result, modulus) != target:
        raise ArithmeticError("Pohlig-Hellman reconstruction failed")
    return result


def prod_int(values: Iterable[int]) -> int:
    result = 1
    for value in values:
        result *= value
    return result


def pollard_kangaroo(
    combine: Callable[[Element, Element], Element],
    scale: Callable[[Element, int], Element],
    identity: Element,
    base: Element,
    target: Element,
    lower: int,
    upper: int,
    *,
    jump_bits: int | None = None,
    runway: int = 4,
    wild_step_factor: int | None = None,
    partition: Callable[[Element], int] = int,
) -> int:
    """Pollard's constant-space lambda method for a known inclusive interval.

    ``combine`` and ``scale`` make the implementation group-generic.  The jump
    table is precomputed, so the hot loop performs one group combination per
    step rather than one exponentiation/scalar multiplication.
    """
    if (
        not 0 <= lower <= upper
        or runway < 1
        or (wild_step_factor is not None and wild_step_factor < 1)
    ):
        raise ValueError("invalid kangaroo interval")
    width = upper - lower + 1
    if jump_bits is None:
        jump_bits = max(2, (width.bit_length() + 1) // 2)
    if not 1 <= jump_bits <= 30:
        raise ValueError("jump_bits must be in [1, 30]")
    jumps = tuple(1 << index for index in range(jump_bits))
    jump_points = tuple(scale(base, jump) for jump in jumps)
    mean_numerator = (1 << jump_bits) - 1
    tame_steps = runway * mean_numerator // jump_bits

    def jump(element: Element) -> tuple[int, Element]:
        index = partition(element) % jump_bits
        return jumps[index], jump_points[index]

    tame_distance = 0
    tame = scale(base, upper)
    for _ in range(tame_steps):
        distance, point = jump(tame)
        tame_distance += distance
        tame = combine(tame, point)

    wild_distance = 0
    wild_steps = 0
    wild = target
    limit = upper - lower + tame_distance
    while wild_distance <= limit:
        if wild_step_factor is not None and wild_steps >= wild_step_factor * tame_steps:
            raise RuntimeError("kangaroo walk cap reached")
        distance, point = jump(wild)
        wild_steps += 1
        wild_distance += distance
        wild = combine(wild, point)
        if wild == tame:
            result = upper + tame_distance - wild_distance
            if lower <= result <= upper and scale(base, result) == target:
                return result
            break
    raise RuntimeError("kangaroo escaped; increase runway or alter the walk")


def multiplicative_kangaroo(
    base: int,
    target: int,
    modulus: int,
    lower: int,
    upper: int,
    *,
    jump_bits: int | None = None,
    runway: int = 4,
    power: Callable[[int, int, int], int] = pow,
) -> int:
    """Use kangaroo's constant space, then complete an escaped walk by BSGS."""
    if modulus <= 1 or gcd(base, modulus) != 1:
        raise ValueError("base must be a unit modulo the modulus")
    base %= modulus
    target %= modulus
    try:
        return pollard_kangaroo(
            lambda left, right: left * right % modulus,
            lambda point, scalar: power(point, scalar, modulus),
            1,
            base,
            target,
            lower,
            upper,
            jump_bits=jump_bits,
            runway=runway,
            wild_step_factor=4,
        )
    except RuntimeError:
        shifted = target * inverse(power(base, lower, modulus), modulus) % modulus
        return lower + bounded_multiplicative_log(
            base, shifted, modulus, upper - lower, power=power
        )
