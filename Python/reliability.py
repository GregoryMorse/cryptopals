"""Exact retry budgets for the repository's 2^-128 failure baseline.

The helpers use integer arithmetic.  A probability claim is meaningful only
when the caller's trials satisfy the documented independence and uniformity
hypotheses; deterministic fixtures and postcondition-verified searches have
zero probability of returning a wrong answer.
"""

SECURITY_BITS = 128
UNIFORM_REJECTION_ATTEMPTS = 256
OPERATION_RETRY_LIMIT = 256
PRIMALITY_ROUNDS = 80
PRIME_CANDIDATE_LIMIT = 1 << 17


def ceil_log2(value: int) -> int:
    """Return ceil(log2(value)) exactly for a positive integer."""
    if value < 1:
        raise ValueError("Value must be positive")
    return (value - 1).bit_length()


def primality_rounds_for_tests(max_tests: int, *, error_bits: int) -> int:
    """Rounds giving at most 2^-error_bits false primes across max_tests.

    Each independent uniform Miller-Rabin base fools any fixed odd composite
    with probability at most 1/4. This budgets only false acceptance; bounded
    witness sampling and prime-search exhaustion require separate allowances.
    """
    if max_tests < 1 or error_bits < 1:
        raise ValueError("Use positive test count and error bits")
    return (error_bits + ceil_log2(max_tests) + 1) // 2


def retry_budget(
    failure_numerator: int,
    denominator: int,
    *,
    security_bits: int = SECURITY_BITS,
) -> int:
    """Minimum IID trials whose all-fail probability is at most 2^-bits."""
    if not 0 <= failure_numerator < denominator or denominator < 1:
        raise ValueError("Use a failure probability in [0, 1)")
    if security_bits < 0:
        raise ValueError("Security bits must be nonnegative")
    if failure_numerator == 0 or security_bits == 0:
        return 1
    attempts = 1
    failed, total = failure_numerator, denominator
    threshold = 1 << security_bits
    while failed * threshold > total:
        failed *= failure_numerator
        total *= denominator
        attempts += 1
    return attempts


def byte_rejection_attempts(output_count: int) -> int:
    """Per-byte draws making any all-zero slot fail with chance <= 2^-128.

    Under independent uniform bytes, a slot fails after r draws with
    probability 256^-r.  The union bound over ``output_count`` slots gives the
    claimed whole-operation budget.
    """
    if output_count < 0:
        raise ValueError("Output count must be nonnegative")
    if output_count == 0:
        return 0
    return (SECURITY_BITS + ceil_log2(output_count) + 7) // 8
