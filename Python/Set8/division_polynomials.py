"""Division polynomials for short Weierstrass curves over odd prime fields.

Each polynomial is stored low coefficient first.  The recurrence tracks whether
an expression contains a factor of y, using y² = x³ + ax + b, so it never
needs a symbolic square root or a rational-function library.
"""

from functools import cache

from .number_theory import inverse

Polynomial = tuple[int, ...]

_KARATSUBA_THRESHOLD = 64


def _schoolbook_convolution(left: Polynomial, right: Polynomial) -> Polynomial:
    if not left or not right:
        return ()
    result = [0] * (len(left) + len(right) - 1)
    for i, coefficient in enumerate(left):
        if coefficient:
            for j, other in enumerate(right):
                result[i + j] += coefficient * other
    return tuple(result)


def _convolution(left: Polynomial, right: Polynomial) -> Polynomial:
    """Exact integer convolution; reduce modulo the field only at the edge."""
    if not left or not right:
        return ()
    short, long = sorted((len(left), len(right)))
    if short < _KARATSUBA_THRESHOLD or long > 2 * short:
        return _schoolbook_convolution(left, right)

    split = long // 2
    left_low, left_high = left[:split], left[split:]
    right_low, right_high = right[:split], right[split:]
    low = _convolution(left_low, right_low)
    high = _convolution(left_high, right_high)
    left_sum = tuple(
        (left_low[i] if i < len(left_low) else 0)
        + (left_high[i] if i < len(left_high) else 0)
        for i in range(max(len(left_low), len(left_high)))
    )
    right_sum = tuple(
        (right_low[i] if i < len(right_low) else 0)
        + (right_high[i] if i < len(right_high) else 0)
        for i in range(max(len(right_low), len(right_high)))
    )
    middle = list(_convolution(left_sum, right_sum))
    for i, coefficient in enumerate(low):
        middle[i] -= coefficient
    for i, coefficient in enumerate(high):
        middle[i] -= coefficient

    result = [0] * (len(left) + len(right) - 1)
    for offset, part in ((0, low), (split, middle), (2 * split, high)):
        for i, coefficient in enumerate(part):
            result[offset + i] += coefficient
    return tuple(result)


def normalize(values: Polynomial, prime: int) -> Polynomial:
    result = [value % prime for value in values]
    while result and result[-1] == 0:
        result.pop()
    return tuple(result)


def add(left: Polynomial, right: Polynomial, prime: int) -> Polynomial:
    return normalize(
        tuple(
            (left[i] if i < len(left) else 0) + (right[i] if i < len(right) else 0)
            for i in range(max(len(left), len(right)))
        ),
        prime,
    )


def negate(value: Polynomial, prime: int) -> Polynomial:
    return normalize(tuple(-coefficient for coefficient in value), prime)


def multiply(left: Polynomial, right: Polynomial, prime: int) -> Polynomial:
    return normalize(_convolution(left, right), prime)


def multiply_reference(left: Polynomial, right: Polynomial, prime: int) -> Polynomial:
    """Simple quadratic route for independent checks of fast multiplication."""
    return normalize(_schoolbook_convolution(left, right), prime)


def _divide_with_inverse(
    left: Polynomial, right: Polynomial, prime: int, inverse_lead: int
) -> tuple[Polynomial, Polynomial]:
    remainder = list(normalize(left, prime))
    quotient = [0] * max(0, len(remainder) - len(right) + 1)
    while len(remainder) >= len(right):
        offset = len(remainder) - len(right)
        factor = remainder[-1] * inverse_lead % prime
        quotient[offset] = factor
        for i, coefficient in enumerate(right):
            remainder[offset + i] = (
                remainder[offset + i] - factor * coefficient
            ) % prime
        while remainder and remainder[-1] == 0:
            remainder.pop()
    return normalize(tuple(quotient), prime), tuple(remainder)


def divide(
    left: Polynomial, right: Polynomial, prime: int
) -> tuple[Polynomial, Polynomial]:
    """Divide with the explicit extended-Euclidean inverse."""
    if not right:
        raise ZeroDivisionError("zero polynomial")
    return _divide_with_inverse(left, right, prime, inverse(right[-1], prime))


def divide_reference(
    left: Polynomial, right: Polynomial, prime: int
) -> tuple[Polynomial, Polynomial]:
    """Reference route using Python's built-in modular inverse."""
    if not right:
        raise ZeroDivisionError("zero polynomial")
    return _divide_with_inverse(left, right, prime, pow(right[-1], -1, prime))


def gcd(left: Polynomial, right: Polynomial, prime: int) -> Polynomial:
    while right:
        left, right = right, divide(left, right, prime)[1]
    if not left:
        return ()
    return multiply(left, (inverse(left[-1], prime),), prime)


def power_mod(
    base: Polynomial, exponent: int, modulus: Polynomial, prime: int
) -> Polynomial:
    if exponent < 0:
        raise ValueError("exponent must be nonnegative")
    result: Polynomial = (1,)
    while exponent:
        if exponent & 1:
            result = divide(multiply(result, base, prime), modulus, prime)[1]
        base = divide(multiply(base, base, prime), modulus, prime)[1]
        exponent >>= 1
    return result


def _scalar_cube(value: int, reference: bool) -> int:
    return value**3 if reference else (value * value) * value


def division_polynomial(
    index: int, a: int, b: int, prime: int, *, reference_powers: bool = False
) -> Polynomial:
    """Return psi_index(x) for odd index; even indices retain one y factor."""
    if index < 1 or index % 2 == 0 or prime <= 3:
        raise ValueError("expected an odd positive index and odd characteristic > 3")
    a, b = a % prime, b % prime
    f = normalize((b, a, 0, 1), prime)
    inverse_two = inverse(2, prime)

    @cache
    def psi(n: int) -> tuple[Polynomial, int]:
        if n == 0:
            return (), 0
        if n == 1:
            return (1,), 0
        if n == 2:
            return (2,), 1
        if n == 3:
            return normalize((-a * a, 12 * b, 6 * a, 0, 3), prime), 0
        if n == 4:
            core = normalize(
                (-8 * b * b - _scalar_cube(a, reference_powers), -4 * a * b,
                 -5 * a * a, 20 * b, 5 * a, 0, 1),
                prime,
            )
            return multiply((4,), core, prime), 1

        def product(
            left: tuple[Polynomial, int], right: tuple[Polynomial, int]
        ) -> tuple[Polynomial, int]:
            coefficients = multiply(left[0], right[0], prime)
            parity = left[1] + right[1]
            return (
                (multiply(coefficients, f, prime), 0)
                if parity == 2
                else (coefficients, parity)
            )

        def cube(value: tuple[Polynomial, int]) -> tuple[Polynomial, int]:
            return product(product(value, value), value)

        def difference(
            left: tuple[Polynomial, int], right: tuple[Polynomial, int]
        ) -> tuple[Polynomial, int]:
            if left[1] != right[1]:
                raise ArithmeticError("division-polynomial parity mismatch")
            return add(left[0], negate(right[0], prime), prime), left[1]

        if n & 1:
            m = n // 2
            first = product(psi(m + 2), cube(psi(m)))
            second = product(psi(m - 1), cube(psi(m + 1)))
            answer = difference(first, second)
            if answer[1]:
                raise ArithmeticError("odd division polynomial retained y")
            return answer
        m = n // 2
        first = product(psi(m + 2), product(psi(m - 1), psi(m - 1)))
        second = product(psi(m - 2), product(psi(m + 1), psi(m + 1)))
        numerator = product(psi(m), difference(first, second))
        if numerator[1]:
            raise ArithmeticError("even division numerator retained y")
        quotient, remainder = divide(numerator[0], f, prime)
        if remainder:
            raise ArithmeticError("division recurrence did not divide by y²")
        return multiply(quotient, (inverse_two,), prime), 1

    coefficients, parity = psi(index)
    if parity:
        raise ArithmeticError("odd division polynomial retained y")
    return coefficients


def division_polynomial_division_free(
    index: int, a: int, b: int, prime: int, *, reference_powers: bool = False
) -> Polynomial:
    """Odd psi via pre-psi recurrence, without inverses or cubic divisions.

    Even intermediates store psi_n/(2y). The odd Ward recurrence supplies
    the missing (2y)^4 = (4f)^2 factor on its even-indexed product.
    The tagged, exact-division implementation remains an independent route.
    """
    if index < 1 or index % 2 == 0 or prime <= 3:
        raise ValueError("expected an odd positive index and odd characteristic > 3")
    a, b = a % prime, b % prime
    f = normalize((b, a, 0, 1), prime)
    psi2_squared = multiply((4,), f, prime)
    psi2_fourth = multiply(psi2_squared, psi2_squared, prime)
    memo: dict[int, Polynomial] = {
        0: (),
        1: (1,),
        2: (1,),
        3: normalize((-a * a, 12 * b, 6 * a, 0, 3), prime),
        4: multiply(
            (2,),
            normalize(
                (-8 * b * b - _scalar_cube(a, reference_powers), -4 * a * b,
                 -5 * a * a, 20 * b, 5 * a, 0, 1),
                prime,
            ),
            prime,
        ),
    }

    def mul(left: Polynomial, right: Polynomial) -> Polynomial:
        return multiply(left, right, prime)

    def cube(value: Polynomial) -> Polynomial:
        return mul(mul(value, value), value)

    def pre_psi(n: int) -> Polynomial:
        if n in memo:
            return memo[n]
        m = n // 2
        if n & 1:
            left = mul(pre_psi(m + 2), cube(pre_psi(m)))
            right = mul(pre_psi(m - 1), cube(pre_psi(m + 1)))
            if m & 1:
                right = mul(right, psi2_fourth)
            else:
                left = mul(left, psi2_fourth)
            result = add(left, negate(right, prime), prime)
        else:
            left = mul(mul(pre_psi(m - 1), pre_psi(m - 1)), pre_psi(m + 2))
            right = mul(pre_psi(m - 2), mul(pre_psi(m + 1), pre_psi(m + 1)))
            result = mul(pre_psi(m), add(left, negate(right, prime), prime))
        memo[n] = result
        return result

    return normalize(pre_psi(index), prime)
