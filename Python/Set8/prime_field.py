"""Manual prime-field square roots for the library-free algorithm route.

The existing elliptic_curve module retains its built-in exponentiation route
as an independent reference. Primality is an input precondition; deterministic
nonresidue search and every Tonelli-Shanks loop have explicit finite limits.
"""

from .number_theory import pow_mod_manual


class SquareRootSearchExhausted(ArithmeticError):
    """Optional nonresidue budget exhausted; no square-root claim is made."""


def legendre_manual(value: int, prime: int) -> int:
    if prime < 3 or prime % 2 == 0:
        raise ValueError("expected an odd prime")
    symbol = pow_mod_manual(value, (prime - 1) // 2, prime)
    if symbol == prime - 1:
        return -1
    if symbol not in (0, 1):
        raise ValueError("Euler criterion failed; expected a prime field")
    return symbol


def square_root_manual(
    value: int, prime: int, *, nonresidue_budget: int | None = None
) -> int | None:
    """Canonical Tonelli-Shanks root, with handwritten modular powers."""
    if prime < 2:
        raise ValueError("expected a prime")
    if nonresidue_budget is not None and nonresidue_budget < 0:
        raise ValueError("nonresidue budget must be nonnegative")
    value %= prime
    if prime == 2 or value == 0:
        return value
    if legendre_manual(value, prime) != 1:
        return None
    if prime % 4 == 3:
        root = pow_mod_manual(value, (prime + 1) // 4, prime)
    else:
        odd, exponent = prime - 1, 0
        while odd % 2 == 0:
            odd //= 2
            exponent += 1
        nonresidue, attempted = 2, 0
        while nonresidue < prime:
            if nonresidue_budget is not None and attempted == nonresidue_budget:
                raise SquareRootSearchExhausted("nonresidue search budget exhausted")
            attempted += 1
            if legendre_manual(nonresidue, prime) == -1:
                break
            nonresidue += 1
        if nonresidue == prime:
            raise ValueError("no quadratic nonresidue; expected an odd prime field")
        root = pow_mod_manual(value, (odd + 1) // 2, prime)
        residue = pow_mod_manual(value, odd, prime)
        factor = pow_mod_manual(nonresidue, odd, prime)
        while residue != 1:
            index, square = 0, residue
            while index < exponent and square != 1:
                square = square * square % prime
                index += 1
            if index >= exponent:
                raise ArithmeticError("Tonelli-Shanks order invariant failed")
            adjustment = pow_mod_manual(factor, 1 << (exponent - index - 1), prime)
            root = root * adjustment % prime
            residue = residue * adjustment * adjustment % prime
            factor = adjustment * adjustment % prime
            exponent = index
    if root * root % prime != value:
        raise ArithmeticError("square-root verification failed")
    return min(root, prime - root)
