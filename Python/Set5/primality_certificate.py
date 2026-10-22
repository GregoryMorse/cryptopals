"""Exact Lucas certificates for primes with a fully factored predecessor.

Certificate construction may use any factorization tool. Verification uses only
integer arithmetic and never asks a probabilistic primality oracle to trust a
factor. Small leaves are checked by trial division; larger factors must have
appeared as earlier certified nodes.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from math import gcd, prod

from Python.Set5.arithmetic import extended_gcd, modexp


@dataclass(frozen=True)
class LucasNode:
    value: int
    base: int
    factors: tuple[int, ...]


def _small_prime(value: int) -> bool:
    if not 2 <= value < 1_000_000:
        return False
    divisor = 2
    while divisor <= value // divisor:
        if value % divisor == 0:
            return False
        divisor += 1
    return True


def verify_lucas_certificate(
    roots: Iterable[int], nodes: Sequence[LucasNode], *, manual: bool = False
) -> bool:
    """Prove each root prime using the complete Lucas criterion recursively.

    For each node n, its listed prime factors multiply to n-1. The displayed
    base a satisfies a^(n-1)=1 (mod n), while for every distinct q|n-1,
    gcd(a^((n-1)/q)-1,n)=1. These equations force every prime divisor of n
    to be at least n, hence n is prime.
    """
    requested = tuple(roots)
    if not requested:
        return False
    certified: set[int] = set()
    power = modexp if manual else pow
    gcd_fn = (lambda a, b: extended_gcd(a, b)[0]) if manual else gcd
    for node in nodes:
        n, base, factors = node.value, node.base, node.factors
        if n <= 2 or n in certified or not factors:
            return False
        if any(factor not in certified and not _small_prime(factor) for factor in factors):
            return False
        if prod(factors) != n - 1 or power(base, n - 1, n) != 1:
            return False
        if any(gcd_fn(power(base, (n - 1) // q, n) - 1, n) != 1 for q in set(factors)):
            return False
        certified.add(n)
    return all(root in certified or _small_prime(root) for root in requested)
