"""GF(2^128) and dense polynomials for the GCM attacks.

Field elements use the ordinary polynomial-bit representation with bit ``i``
as the coefficient of x^i and modulus x^128 + x^7 + x^2 + x + 1.
"""

from collections.abc import Iterable
from dataclasses import dataclass

FIELD_BITS = 128
MASK = (1 << FIELD_BITS) - 1
REDUCTION = 0x87
FIELD_SIZE = 1 << FIELD_BITS
Polynomial = tuple[int, ...]


def reverse_byte(value: int) -> int:
    """Reverse eight bits by the same shift/OR loop used in the Lean model."""
    if not 0 <= value < 256:
        raise ValueError("a byte has eight bits")
    result = 0
    for _ in range(8):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


BIT_REVERSE = bytes(reverse_byte(value) for value in range(256))


def add(left: int, right: int) -> int:
    return left ^ right


def multiply(left: int, right: int) -> int:
    result = 0
    left &= MASK
    right &= MASK
    while right:
        if right & 1:
            result ^= left
        right >>= 1
        carry = left >> (FIELD_BITS - 1)
        left = (left << 1) & MASK
        if carry:
            left ^= REDUCTION
    return result


def power(base: int, exponent: int) -> int:
    if exponent < 0:
        return power(inverse(base), -exponent)
    result = 1
    while exponent:
        if exponent & 1:
            result = multiply(result, base)
        base = multiply(base, base)
        exponent >>= 1
    return result


def inverse(value: int) -> int:
    if value == 0:
        raise ValueError("zero has no field inverse")
    return power(value, FIELD_SIZE - 2)


def square_root(value: int) -> int:
    result = value
    for _ in range(FIELD_BITS - 1):
        result = multiply(result, result)
    return result


def block_to_field(block: bytes, *, manual_controls: bool = True) -> int:
    if len(block) != 16:
        raise ValueError("field blocks are exactly 16 bytes")
    if manual_controls:
        result = 0
        for index in range(15, -1, -1):
            result = (result << 8) | reverse_byte(block[index])
        return result
    return int.from_bytes(bytes(BIT_REVERSE[value] for value in reversed(block)), "big")


def field_to_block(value: int, *, manual_controls: bool = True) -> bytes:
    if not 0 <= value <= MASK:
        raise ValueError("value is outside GF(2^128)")
    if manual_controls:
        encoded = bytearray(16)
        for index in range(16):
            encoded[index] = reverse_byte(value & 0xFF)
            value >>= 8
        return bytes(encoded)
    encoded = value.to_bytes(16, "big")
    return bytes(BIT_REVERSE[byte] for byte in reversed(encoded))


def poly(values: Iterable[int]) -> Polynomial:
    result = tuple(value & MASK for value in values)
    last = len(result)
    while last and result[last - 1] == 0:
        last -= 1
    return result[:last]


def poly_degree(value: Polynomial) -> int:
    return len(value) - 1


def poly_add(left: Polynomial, right: Polynomial) -> Polynomial:
    size = max(len(left), len(right))
    return poly(
        (left[index] if index < len(left) else 0)
        ^ (right[index] if index < len(right) else 0)
        for index in range(size)
    )


def poly_multiply(left: Polynomial, right: Polynomial) -> Polynomial:
    if not left or not right:
        return ()
    result = [0] * (len(left) + len(right) - 1)
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            result[i + j] ^= multiply(a, b)
    return poly(result)


def poly_divmod(
    dividend: Polynomial, divisor: Polynomial
) -> tuple[Polynomial, Polynomial]:
    dividend, divisor = poly(dividend), poly(divisor)
    if not divisor:
        raise ZeroDivisionError("polynomial division by zero")
    remainder = list(dividend)
    quotient = [0] * max(0, len(dividend) - len(divisor) + 1)
    leading_inverse = inverse(divisor[-1])
    while len(remainder) >= len(divisor):
        coefficient = multiply(remainder[-1], leading_inverse)
        offset = len(remainder) - len(divisor)
        quotient[offset] ^= coefficient
        for index, value in enumerate(divisor):
            remainder[offset + index] ^= multiply(coefficient, value)
        while remainder and remainder[-1] == 0:
            remainder.pop()
    return poly(quotient), poly(remainder)


def poly_mod(dividend: Polynomial, divisor: Polynomial) -> Polynomial:
    return poly_divmod(dividend, divisor)[1]


def poly_monic(value: Polynomial) -> Polynomial:
    if not value:
        return ()
    factor = inverse(value[-1])
    return poly(multiply(coefficient, factor) for coefficient in value)


def poly_gcd(left: Polynomial, right: Polynomial) -> Polynomial:
    left, right = poly(left), poly(right)
    while right:
        left, right = right, poly_mod(left, right)
    return poly_monic(left)


def poly_powmod(base: Polynomial, exponent: int, modulus: Polynomial) -> Polynomial:
    if exponent < 0:
        raise ValueError("polynomial exponent must be nonnegative")
    result = poly_mod((1,), modulus)
    base = poly_mod(base, modulus)
    while exponent:
        if exponent & 1:
            result = poly_mod(poly_multiply(result, base), modulus)
        base = poly_mod(poly_multiply(base, base), modulus)
        exponent >>= 1
    return result


def poly_derivative(value: Polynomial) -> Polynomial:
    return poly(value[index] if index & 1 else 0 for index in range(1, len(value)))


def _exact_quotient(dividend: Polynomial, divisor: Polynomial) -> Polynomial:
    quotient, remainder = poly_divmod(dividend, divisor)
    if remainder:
        raise ArithmeticError("polynomial division was not exact")
    return quotient


@dataclass(frozen=True)
class PolynomialFactor:
    coefficients: Polynomial
    multiplicity: int


@dataclass(frozen=True)
class PolynomialFactorization:
    leading_coefficient: int
    factors: tuple[PolynomialFactor, ...]

    def reconstruct(self) -> Polynomial:
        result = (self.leading_coefficient,)
        for factor in self.factors:
            for _ in range(factor.multiplicity):
                result = poly_multiply(result, factor.coefficients)
        return result


def certifies_factorization(
    value: Polynomial, result: PolynomialFactorization, *, manual_controls: bool = False
) -> bool:
    """Check a factor list independently of the algorithm that produced it."""
    value = poly(value)
    if not value or result.leading_coefficient != value[-1]:
        return False
    remaining_degree = len(value) - 1
    for factor in result.factors:
        degree = len(factor.coefficients) - 1
        if (
            factor.multiplicity <= 0
            or degree <= 0
            or factor.multiplicity * degree > remaining_degree
            or poly(factor.coefficients) != factor.coefficients
            or poly_monic(factor.coefficients) != factor.coefficients
            or not is_irreducible(factor.coefficients, manual_controls=manual_controls)
        ):
            return False
        remaining_degree -= factor.multiplicity * degree
    return remaining_degree == 0 and result.reconstruct() == value


def square_free_decomposition(
    value: Polynomial, *, manual_sort: bool = False
) -> tuple[PolynomialFactor, ...]:
    """Separate a monic polynomial into coprime square-free multiplicity layers."""
    value = poly_monic(poly(value))
    if not value:
        raise ValueError("zero polynomial has no finite factorization")
    if poly_degree(value) == 0:
        return ()
    repeated = poly_gcd(value, poly_derivative(value))
    remaining = _exact_quotient(value, repeated)
    factors: list[PolynomialFactor] = []
    multiplicity = 1
    while remaining != (1,):
        shared = poly_gcd(remaining, repeated)
        layer = _exact_quotient(remaining, shared)
        if layer != (1,):
            factors.append(PolynomialFactor(layer, multiplicity))
        remaining = shared
        repeated = _exact_quotient(repeated, shared)
        multiplicity += 1
    if repeated != (1,):
        if manual_sort:
            for index in range(1, len(repeated), 2):
                if repeated[index]:
                    raise ArithmeticError("inseparable remainder is not a square")
            root_values: list[int] = []
            for index in range(0, len(repeated), 2):
                root_values.append(square_root(repeated[index]))
            root = poly(root_values)
            for factor in square_free_decomposition(root, manual_sort=True):
                factors.append(
                    PolynomialFactor(factor.coefficients, 2 * factor.multiplicity)
                )
        else:
            if any(repeated[index] for index in range(1, len(repeated), 2)):
                raise ArithmeticError("inseparable remainder is not a square")
            root = poly(
                square_root(repeated[index]) for index in range(0, len(repeated), 2)
            )
            factors.extend(
                PolynomialFactor(factor.coefficients, 2 * factor.multiplicity)
                for factor in square_free_decomposition(root)
            )
    if manual_sort:
        ordered: list[PolynomialFactor] = []
        # Process the tail first, then insert the head, matching Lean's sort.
        for factor in reversed(factors):
            index = 0
            while (
                index < len(ordered)
                and factor.multiplicity > ordered[index].multiplicity
            ):
                index += 1
            ordered.insert(index, factor)
        return tuple(ordered)
    return tuple(sorted(factors, key=lambda factor: factor.multiplicity))


def square_free_part(value: Polynomial) -> Polynomial:
    """Return the monic radical, keeping every irreducible factor exactly once."""
    result: Polynomial = (1,)
    for factor in square_free_decomposition(value):
        result = poly_multiply(result, factor.coefficients)
    return result


def _frobenius_mod(
    value: Polynomial, modulus: Polynomial, steps: int = FIELD_BITS
) -> Polynomial:
    for _ in range(steps):
        value = poly_mod(poly_multiply(value, value), modulus)
    return value


def distinct_degree_factorization(
    value: Polynomial,
) -> tuple[tuple[Polynomial, int], ...]:
    """Group the irreducible factors of a square-free polynomial by their degree."""
    value = poly_monic(poly(value))
    if not value:
        raise ValueError("zero polynomial has no finite factorization")
    if poly_gcd(value, poly_derivative(value)) != (1,):
        raise ValueError("distinct-degree input must be square-free")
    x: Polynomial = (0, 1)
    frobenius = poly_mod(x, value)
    degree = 1
    factors: list[tuple[Polynomial, int]] = []
    while 2 * degree <= poly_degree(value):
        frobenius = _frobenius_mod(frobenius, value)
        layer = poly_gcd(value, poly_add(frobenius, x))
        if layer != (1,):
            factors.append((layer, degree))
            value = _exact_quotient(value, layer)
            frobenius = poly_mod(frobenius, value)
        degree += 1
    if value != (1,):
        factors.append((value, poly_degree(value)))
    return tuple(factors)


def linear_factor_part(value: Polynomial) -> Polynomial:
    """Compute gcd(f, x^(2^128)-x), the product of all linear factors."""
    value = poly_monic(poly(value))
    if not value:
        raise ValueError("zero polynomial has every field element as a root")
    if poly_degree(value) <= 0:
        return ()
    x: Polynomial = (0, 1)
    frobenius = _frobenius_mod(poly_mod(x, value), value)
    return poly_gcd(value, poly_add(frobenius, x))


def _trace_mod(
    seed: Polynomial, modulus: Polynomial, steps: int = FIELD_BITS
) -> Polynomial:
    trace: Polynomial = ()
    term = poly_mod(seed, modulus)
    for _ in range(steps):
        trace = poly_add(trace, term)
        term = poly_mod(poly_multiply(term, term), modulus)
    return trace


def _trace_seeds() -> Iterable[Polynomial]:
    # Cheap mixed seeds usually split first; the full coefficient basis below
    # guarantees separation if every shortcut is trivial.
    for counter in range(1, 9):
        yield poly((counter, 1, multiply(counter, counter) ^ 1))
    for bit in range(FIELD_BITS - 1, -1, -1):
        yield (0, 1 << bit)


def _split_linear(value: Polynomial, output: list[Polynomial]) -> None:
    degree = poly_degree(value)
    if degree == 1:
        output.append(poly_monic(value))
        return
    # If two distinct roots differ by δ, the trace pairing Tr(aδ) is nonzero
    # for some a. The final 128 seeds span every choice of a.
    for seed in _trace_seeds():
        divisor = poly_gcd(_trace_mod(seed, value), value)
        if 0 < poly_degree(divisor) < degree:
            quotient, remainder = poly_divmod(value, divisor)
            if remainder:
                raise ArithmeticError("factor split was not exact")
            _split_linear(divisor, output)
            _split_linear(quotient, output)
            return
    raise ArithmeticError("field trace basis failed to separate distinct roots")


def _try_factor_split(
    value: Polynomial, divisor: Polynomial, degree: int
) -> tuple[Polynomial, ...] | None:
    if not 0 < poly_degree(divisor) < poly_degree(value):
        return None
    return (
        *equal_degree_factorization(divisor, degree),
        *equal_degree_factorization(_exact_quotient(value, divisor), degree),
    )


def cubic_exponent(degree: int) -> int:
    """Build (2^(128*degree) - 1)/3 from its alternating binary digits."""
    if degree < 0:
        raise ValueError("factor degree must be nonnegative")
    exponent = 0
    for bit in range(0, FIELD_BITS * degree, 2):
        exponent += 1 << bit
    return exponent


def equal_degree_factorization(
    value: Polynomial, degree: int
) -> tuple[Polynomial, ...]:
    """Cantor–Zassenhaus with a complete deterministic absolute-trace fallback."""
    value = poly_monic(poly(value))
    size = poly_degree(value)
    if degree < 1 or size < degree or size % degree:
        raise ValueError("invalid equal-degree factorization dimensions")
    if size == degree:
        return (value,)
    if degree == 1:
        factors: list[Polynomial] = []
        _split_linear(value, factors)
        return tuple(factors)
    exponent = cubic_exponent(degree)
    # The cubic-residue split described in Cryptopals: gcd first also catches
    # seed values that are zero in only some of the component fields.
    for counter in range(1, 9):
        seed = poly((counter, 1, multiply(counter, counter) ^ 1))
        divisor = poly_gcd(seed, value)
        split = _try_factor_split(value, divisor, degree)
        if split is not None:
            return split
        if divisor == (1,):
            divisor = poly_gcd(
                poly_add(poly_powmod(seed, exponent, value), (1,)), value
            )
            split = _try_factor_split(value, divisor, degree)
            if split is not None:
                return split
    # Every CRT component is GF(2^(128*degree)). Its absolute trace lies in
    # GF(2), and all coefficient monomials span the residue algebra.
    for power_index in range(1, size):
        for bit in range(FIELD_BITS - 1, -1, -1):
            seed = (0,) * power_index + (1 << bit,)
            divisor = poly_gcd(_trace_mod(seed, value, FIELD_BITS * degree), value)
            split = _try_factor_split(value, divisor, degree)
            if split is not None:
                return split
    raise ArithmeticError("complete trace basis failed to split equal-degree factors")


def is_irreducible(
    value: Polynomial, *, manual_controls: bool = False
) -> bool:
    """Rabin's criterion over GF(2^128), with no probabilistic primality test."""
    value = poly_monic(poly(value))
    degree = poly_degree(value)
    if degree < 1:
        return False
    prime_divisors: list[int] = []
    remaining = degree
    divisor = 2
    while divisor * divisor <= remaining:
        if remaining % divisor == 0:
            prime_divisors.append(divisor)
            while remaining % divisor == 0:
                remaining //= divisor
        divisor += 1
    if remaining > 1:
        prime_divisors.append(remaining)
    check_steps: list[int] = []
    for prime in prime_divisors:
        check_steps.append(degree // prime)
    fast_steps = None if manual_controls else set(check_steps)
    x = poly_mod((0, 1), value)
    frobenius = x
    for step in range(1, degree + 1):
        frobenius = _frobenius_mod(frobenius, value)
        if manual_controls:
            targeted = False
            for target in check_steps:
                if target == step:
                    targeted = True
                    break
        else:
            assert fast_steps is not None
            targeted = step in fast_steps
        if targeted and poly_gcd(value, poly_add(frobenius, x)) != (1,):
            return False
    return frobenius == x


def factor_polynomial(
    value: Polynomial, *, manual_sort: bool = False
) -> PolynomialFactorization:
    """Factor a nonzero polynomial, keeping its scalar and multiplicities."""
    value = poly(value)
    if not value:
        raise ValueError("zero polynomial has every field element as a root")
    factors: list[PolynomialFactor] = []
    for layer in square_free_decomposition(value, manual_sort=manual_sort):
        for group, degree in distinct_degree_factorization(layer.coefficients):
            leaves = equal_degree_factorization(group, degree)
            if manual_sort:
                for factor in leaves:
                    factors.append(PolynomialFactor(factor, layer.multiplicity))
            else:
                factors.extend(
                    PolynomialFactor(factor, layer.multiplicity)
                    for factor in leaves
                )
    if manual_sort:
        ordered: list[PolynomialFactor] = []
        for factor in reversed(factors):
            key = (len(factor.coefficients), factor.coefficients)
            index = 0
            while index < len(ordered) and key > (
                len(ordered[index].coefficients),
                ordered[index].coefficients,
            ):
                index += 1
            ordered.insert(index, factor)
        sorted_factors = tuple(ordered)
    else:
        sorted_factors = tuple(
            sorted(
                factors,
                key=lambda factor: (
                    poly_degree(factor.coefficients),
                    factor.coefficients,
                ),
            )
        )
    result = PolynomialFactorization(value[-1], sorted_factors)
    if not certifies_factorization(value, result, manual_controls=manual_sort):
        raise ArithmeticError("factorization postcondition failed")
    return result


def linear_roots(
    value: Polynomial, *, manual_sort: bool = False
) -> tuple[int, ...]:
    factorization = factor_polynomial(value, manual_sort=manual_sort)
    if manual_sort:
        extracted: list[int] = []
        for factor in factorization.factors:
            if len(factor.coefficients) == 2:
                extracted.append(factor.coefficients[0])
        roots = tuple(extracted)
        for root in roots:
            if poly_mod(value, (root, 1)):
                raise ArithmeticError("factorization returned a non-root")
    else:
        roots_unsorted = (
            factor.coefficients[0]
            for factor in factorization.factors
            if poly_degree(factor.coefficients) == 1
        )
        roots = tuple(sorted(roots_unsorted))
        if not all(poly_mod(value, (root, 1)) == () for root in roots):
            raise ArithmeticError("factorization returned a non-root")
    return roots
