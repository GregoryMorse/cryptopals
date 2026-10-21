"""Exact, finitely bounded auxiliary-prime selection for Schoof."""


def trial_prime(value: int) -> bool:
    """Test every possible divisor through the square root, without an RNG."""
    if value < 2:
        return False
    divisor = 2
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 1
    return True


def next_prime(previous: int) -> int:
    """Find the first prime in (previous, 2*previous], using Bertrand's bound."""
    if previous < 1:
        raise ValueError("The previous value must be positive")
    for candidate in range(previous + 1, 2 * previous + 1):
        if trial_prime(candidate):
            return candidate
    raise ArithmeticError("The bounded prime search contradicted Bertrand's theorem")


def select_odd_auxiliaries(field: int, bound: int) -> tuple[int, ...]:
    """Stop at sufficient CRT width; skip the characteristic within each step."""
    if field < 5 or bound < 0:
        raise ValueError("Use a field of at least five and a nonnegative bound")
    previous, modulus = 2, 1
    primes: list[int] = []
    for _ in range((2 * bound).bit_length()):
        if modulus > 2 * bound:
            return tuple(primes)
        prime = next_prime(previous)
        if prime == field:
            prime = next_prime(prime)
        primes.append(prime)
        previous, modulus = prime, modulus * prime
    if modulus > 2 * bound:
        return tuple(primes)
    raise ArithmeticError("The auxiliary-prime prefix exceeded its proved fuel bound")
