"""General-prime Elkies kernels in the legacy eta-quotient convention.

The modular derivatives give the normalized isogenous curve and kernel
coordinate sum; the Weierstrass-series exponential then constructs its
degree-(ell-1)/2 kernel. This ports the actual legacy algorithm, without a
proposed order. Schoof (1995), sections 7-8, supplies the theory; the eta
convention and its remaining formal obligations are in RESEARCH_PAPERS.md.

Candidate kernels are checked in the small quotient before any trace is
accepted. Both Frobenius coordinates determine the signed eigenvalue.
Exceptional/vanishing-denominator inputs explicitly return no certificate,
so the caller can use deterministic Schoof. These checks do not replace
the still-required global modular-function/isogeny formalization.
"""

from __future__ import annotations

from dataclasses import dataclass

from .division_polynomials import (
    Polynomial,
    add,
    divide,
    division_polynomial,
    gcd,
    multiply_reference,
    negate,
    normalize,
    power_mod,
)
from .eta_modular import EtaModularRelation, _SeriesRing, eta_modular_relation
from .number_theory import inverse, pow_mod_manual
from .prime_field import SquareRootSearchExhausted, square_root_manual
from .schoof import (
    _polynomial_inverse_mod,
    _SplitTorsionComponent,
    _TorsionComponent,
)
from .schoof_primes import trial_prime
from .sea_regular import regular_proposal


@dataclass(frozen=True)
class ElkiesResidue:
    ell: int
    modular_root: int
    kernel: Polynomial
    target_a: int
    target_b: int
    coordinate_sum: int
    eigenvalue: int
    trace: int


def _validate_auxiliary(p: int, ell: int) -> None:
    if p <= 3 or ell < 3 or not trial_prime(ell) or p % ell == 0:
        raise ValueError(
            "expected an odd auxiliary prime distinct from the characteristic"
        )


def _partial(
    relation: EtaModularRelation, x: int, y: int, p: int, dx: int, dy: int
) -> int:
    """Evaluate the actual monomial exponents, including sparse/zero rows."""
    result = 0
    for i, row in enumerate(relation.coefficients):
        if i < dx:
            continue
        for j, coefficient in enumerate(row):
            if j < dy or not coefficient:
                continue
            for k in range(dx):
                coefficient *= i - k
            for k in range(dy):
                coefficient *= j - k
            result += (
                coefficient
                * pow_mod_manual(x, i - dx, p)
                * pow_mod_manual(y, j - dy, p)
            )
    return result % p


def _isogenous_curves(a: int, b: int, p: int, relation: EtaModularRelation, g: int):
    """Yield (A_tilde,B_tilde,p1) for a root of the eta modular relation."""
    ell, s = relation.ell, relation.s

    def inv(value):
        return inverse(value, p)

    def power(value, exponent):
        return pow_mod_manual(value, exponent, p)

    e4, e6 = -a * inv(3) % p, -b * inv(2) % p
    delta = (e4**3 - e6**2) * inv(1728) % p
    j = e4**3 * inv(delta) % p
    eg, ej = _partial(relation, g, j, p, 1, 0), _partial(relation, g, j, p, 0, 1)
    exy = _partial(relation, g, j, p, 1, 1)
    dg, dj = g * eg % p, j * ej % p
    delta_l = delta * power(g, 12 // s) * inv(power(ell, 12)) % p
    j_dot = -e4 * e4 * e6 * inv(delta) % p
    if dj == 0:
        # Differentiate Phi(g,j)=0 twice: the j-j partial need not vanish.
        e2_dot = 12 * _partial(relation, g, j, p, 0, 2) * j_dot**2 * inv(s * dg) % p
        e4_l = (e4 + 12 * e2_dot) * inv(ell * ell) % p
        j_l = e4_l**3 * inv(delta_l) % p
        root = square_root_manual(
            (j_l - 1728) * delta_l, p, nonresidue_budget=p.bit_length()
        )
        if root is None:
            return
        a_l = -3 * power(ell, 4) * e4_l % p
        # Both signs are candidates; the kernel/torsion/eigenvalue checks decide.
        for b_l in sorted(
            {2 * power(ell, 6) * root % p, -2 * power(ell, 6) * root % p}
        ):
            yield a_l, b_l, 0
        return
    e2 = -12 * e6 * dj * inv(s * e4 * dg) % p
    g_dot = -s * inv(12) * e2 * g % p
    e0 = e6 * inv(e4 * e2) % p
    dg_dot = (
        g_dot * eg + g * (g_dot * _partial(relation, g, j, p, 2, 0) + j_dot * exy)
    ) % p
    dj_dot = (
        j_dot * ej + j * (j_dot * _partial(relation, g, j, p, 0, 2) + g_dot * exy)
    ) % p
    e0_dot = (-s * dg_dot * inv(12) - e0 * dj_dot) * inv(dj) % p
    e4_l = (
        (
            e4
            - e2 * (12 * e0_dot * inv(e0) + 6 * e4 * e4 * inv(e6) - 4 * e6 * inv(e4))
            + e2 * e2
        )
        * inv(ell * ell)
        % p
    )
    j_l = e4_l**3 * inv(delta_l) % p
    f = power(ell, s) * inv(g) % p
    f_dot = s * e2 * f * inv(12) % p
    j_l_dot = (
        -f_dot
        * _partial(relation, f, j_l, p, 1, 0)
        * inv(ell * _partial(relation, f, j_l, p, 0, 1))
    ) % p
    e6_l = -e4_l * j_l_dot * inv(j_l) % p
    yield (
        -3 * power(ell, 4) * e4_l % p,
        -2 * power(ell, 6) * e6_l % p,
        -ell * e2 * inv(2) % p,
    )


def _weierstrass_coefficients(terms: int, a: int, b: int, p: int) -> list[int]:
    """wp(z)=z^-2+sum(c_k*z^(2k)), from wp'^2=4(wp^3+a*wp+b)."""
    c = [0] * (terms + 1)
    if terms >= 1:
        c[1] = -a * inverse(5, p) % p
    if terms >= 2:
        c[2] = -b * inverse(7, p) % p
    for k in range(3, terms + 1):
        c[k] = (
            3
            * sum(c[h] * c[k - 1 - h] for h in range(1, k - 1))
            * inverse((k - 2) * (2 * k + 3), p)
        ) % p
    if c != _weierstrass_coefficients_from_ode(terms, a, b, p):
        raise ArithmeticError("Weierstrass coefficient routes disagree")
    return c


def _weierstrass_coefficients_from_ode(terms: int, a: int, b: int, p: int) -> list[int]:
    """Independent recurrence from (t U' - U)^2 = U^3 + a t^2 U + b t^3."""
    unit = [1, 0] + [0] * terms
    differential = [-1, 0] + [0] * terms
    for n in range(2, terms + 2):
        left = sum(differential[i] * differential[n - i] for i in range(1, n))
        cube = sum(
            unit[i] * unit[j] * unit[n - i - j]
            for i in range(n + 1)
            for j in range(n - i + 1)
        )
        unit[n] = (
            (left - cube - a * unit[n - 2] - (b if n == 3 else 0))
            * inverse(2 * n + 1, p)
        ) % p
        differential[n] = (n - 1) * unit[n] % p
    return [0, *unit[2:]]


def kernel_from_isogenous_curve(
    ell: int, a: int, b: int, target_a: int, target_b: int, coordinate_sum: int, p: int
) -> Polynomial:
    """The section-8 exponential/extraction algorithm; no torsion root search."""
    _validate_auxiliary(p, ell)
    d = (ell - 1) // 2
    c = _weierstrass_coefficients(d - 1, a, b, p)
    target = _weierstrass_coefficients(d - 1, target_a, target_b, p)
    y = [0] * (d + 1)
    y[1] = -coordinate_sum % p
    for k in range(1, d):
        y[k + 1] = (ell * c[k] - target[k]) * inverse((2 * k + 1) * (2 * k + 2), p) % p
    # exp(Y): n*H_n=sum(k*Y_k*H_(n-k)), avoiding factorial intermediates.
    h = [1] + [0] * d
    for n in range(1, d + 1):
        h[n] = sum(k * y[k] * h[n - k] for k in range(1, n + 1)) * inverse(n, p) % p
    ring = _SeriesRing(p)
    wp_unit = [1, 0] + c[1:]
    powers = [[1] + [0] * d]
    for _ in range(d):
        powers.append(ring.multiply(powers[-1], wp_unit, d + 1))
    kernel = [0] * (d + 1)
    residual = h.copy()
    for degree in range(d, -1, -1):
        shift = d - degree
        coefficient = residual[shift]
        kernel[degree] = coefficient
        for k in range(d + 1 - shift):
            residual[k + shift] = (
                residual[k + shift] - coefficient * powers[degree][k]
            ) % p
    if any(residual) or kernel[-1] != 1:
        raise ArithmeticError("kernel-series extraction failed")
    return tuple(kernel)


def velu_target_from_kernel(
    a: int, b: int, kernel: Polynomial, p: int
) -> tuple[int, int, int]:
    """Return Vélu's normalized target and distinct-abscissa sum.

    Newton's identities recover the first three power sums from the monic
    kernel without factoring it. Each root represents both signs of a
    nonzero kernel point.
    """
    if p <= 3 or len(kernel) < 2 or kernel[-1] % p != 1:
        raise ValueError("expected a positive-degree monic kernel")
    d = len(kernel) - 1
    c1 = kernel[d - 1] % p
    c2 = kernel[d - 2] % p if d >= 2 else 0
    c3 = kernel[d - 3] % p if d >= 3 else 0
    s1 = -c1 % p
    s2 = (c1 * c1 - 2 * c2) % p
    s3 = (-c1 * s2 - c2 * s1 - 3 * c3) % p
    target_a = (a - 5 * (6 * s2 + 2 * a * d)) % p
    target_b = (b - 7 * (10 * s3 + 6 * a * s1 + 4 * b * d)) % p
    return target_a, target_b, s1


def _kernel_at_point(ring: _TorsionComponent, kernel: Polynomial, point):
    """Homogenized kernel(X/Z^2)*Z^(2d), using only quotient operations."""
    z_squared = ring.mul(point[2], point[2])
    z_power, value = ring.one, ring.scale(ring.one, kernel[-1])
    for coefficient in reversed(kernel[:-1]):
        z_power = ring.mul(z_power, z_squared)
        value = ring.add(ring.mul(value, point[0]), ring.scale(z_power, coefficient))
    return value


def _signed_eigenvalue(
    ring: _TorsionComponent, p: int, ell: int, kernel: Polynomial
) -> int | None:
    """Check all components, including both y signs and exceptional additions."""
    try:
        point = ring.x, ring.y, ring.one
        xp = ring.polys.power(ring.x[0], p)
        yp = ring.project(((), ring.polys.power(ring.f, (p - 1) // 2)))
        frobenius = (xp, ()), yp, ring.one
        current = point
        matches = []
        for scalar in range(1, (ell - 1) // 2 + 1):
            # Verify the whole candidate is the cyclic subgroup's x-coordinate
            # set, rather than an arbitrary mixture of torsion factors.
            if _kernel_at_point(ring, kernel, current) != ring.zero:
                return None
            if ring.same_point(frobenius, current):
                matches.append(scalar)
            opposite = current[0], ring.neg(current[1]), current[2]
            if ring.same_point(frobenius, opposite):
                matches.append(ell - scalar)
            if scalar < (ell - 1) // 2:
                current = ring.add_points(current, point)
        return matches[0] if len(matches) == 1 else None
    except _SplitTorsionComponent as split:
        eigenvalues = {
            _signed_eigenvalue(child, p, ell, kernel)
            for child in ring.split(split.value)
        }
        return eigenvalues.pop() if len(eigenvalues) == 1 else None


def checked_kernel_eigenvalue(
    a: int, b: int, p: int, ell: int, kernel: Polynomial
) -> int | None:
    _validate_auxiliary(p, ell)
    if (4 * a**3 + 27 * b**2) % p == 0:
        raise ValueError("singular curve")
    if len(kernel) != (ell - 1) // 2 + 1 or kernel[-1] != 1:
        return None
    derivative = normalize(
        tuple(i * kernel[i] for i in range(1, len(kernel))), p
    )
    cubic = (b % p, a % p, 0, 1)
    if (
        len(gcd(kernel, derivative, p)) != 1
        or len(gcd(kernel, cubic, p)) != 1
    ):
        return None
    if not _unit_bezout_certificate(derivative, kernel, p) or not (
        _unit_bezout_certificate(cubic, kernel, p)
    ):
        return None
    eigenvalue = _signed_eigenvalue(
        _TorsionComponent(p, a, b, kernel), p, ell, kernel
    )
    # The final division-polynomial check certifies prime-order torsion for
    # every kernel root; a separate scalar-multiplication guard is redundant.
    if eigenvalue is None or not kernel_divides_division_polynomial(
        a, b, p, ell, kernel
    ):
        return None
    return eigenvalue


def _unit_bezout_certificate(
    value: Polynomial, kernel: Polynomial, prime: int
) -> bool:
    """Check `value·inverse = kernel·quotient + 1` independently of GCD."""
    try:
        inverse_value = _polynomial_inverse_mod(value, kernel, prime)
    except ZeroDivisionError:
        return False
    product = multiply_reference(value, inverse_value, prime)
    quotient, remainder = divide(product, kernel, prime)
    return remainder == (1,) and add(
        multiply_reference(kernel, quotient, prime), (1,), prime
    ) == product


def kernel_divides_division_polynomial(
    a: int, b: int, p: int, ell: int, kernel: Polynomial
) -> bool:
    """Certify the factor with division and independent schoolbook multiplication."""
    _validate_auxiliary(p, ell)
    if not kernel:
        return False
    polynomial = division_polynomial(ell, a, b, p)
    quotient, remainder = divide(polynomial, kernel, p)
    return not remainder and multiply_reference(quotient, kernel, p) == normalize(
        polynomial, p
    )


def elkies_trace_residue(
    a: int, b: int, p: int, ell: int, *, integer_relation: bool = False
) -> ElkiesResidue | None:
    """Return a checked general Elkies result, or explicitly defer to Schoof."""
    _validate_auxiliary(p, ell)
    denominator = (4 * a**3 + 27 * b**2) % p
    if not denominator:
        raise ValueError("singular curve")
    # The accepted quotient-coefficient certificate uses local precision
    # max(7, ell), with every denominator below the characteristic.
    # The caller completes these boundary cases with exact Schoof residues.
    if p <= max(7, ell):
        return None
    j = 1728 * 4 * a**3 * inverse(denominator, p) % p
    if j in (0, 1728 % p):
        return None
    try:
        relation = eta_modular_relation(ell, modulus=None if integer_relation else p)
        specialized = relation.specialize(j, p)
        fixed = gcd(
            specialized,
            add(power_mod((0, 1), p, specialized, p), negate((0, 1), p), p),
            p,
        )
        if len(fixed) == 2:
            roots = (-fixed[0] % p,)
        elif len(fixed) == 3:
            root = square_root_manual(
                fixed[1] ** 2 - 4 * fixed[0], p, nonresidue_budget=p.bit_length()
            )
            if root is None:
                return None
            roots = tuple(
                sorted(
                    {(-fixed[1] + sign * root) * inverse(2, p) % p for sign in (-1, 1)}
                )
            )
        else:
            return None
    except (ValueError, SquareRootSearchExhausted):
        return None  # A nonunit Newton denominator: use integer relation or Schoof.
    for root in roots:
        try:
            # The regular signed route also covers dj=0 and special targets.
            # _isogenous_curves retains the independent dual/square-root route.
            target_a, target_b, coordinate_sum = regular_proposal(a, b, p, relation, root)
            kernel = kernel_from_isogenous_curve(
                ell, a, b, target_a, target_b, coordinate_sum, p
            )
            if velu_target_from_kernel(a, b, kernel, p) != (
                target_a % p,
                target_b % p,
                coordinate_sum % p,
            ):
                continue
            eigenvalue = checked_kernel_eigenvalue(a, b, p, ell, kernel)
            if eigenvalue is not None:
                trace = (eigenvalue + p * inverse(eigenvalue, ell)) % ell
                return ElkiesResidue(
                    ell,
                    root,
                    kernel,
                    target_a,
                    target_b,
                    coordinate_sum,
                    eigenvalue,
                    trace,
                )
        except (ValueError, SquareRootSearchExhausted):
            continue  # Explicit derivative/series denominator exception.
    return None
