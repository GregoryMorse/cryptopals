"""RC4 single-byte bias recovery with an explicit confidence contract."""

from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256
from math import log, log1p

from Python.data import DATA
from Python.entropy import Entropy, SecureEntropy
from Python.reliability import SECURITY_BITS

COOKIE = b"BE SURE TO DRINK YOUR OVALTINE"
Z16_INDEX = 15
Z32_INDEX = 31
Z16_BIAS = 0xF0
Z32_BIAS = 0xE0
REFERENCE_TABLE_SHA256 = (
    "de08d923f9b049a0f5a14fb1889c35dcff9d681989d9a4f7327c6598cbe6c9f9"
)
REFERENCE_CONDITIONAL_SAMPLE_BUDGET = 1_016_985_400
REFERENCE_LOG_SCALE_BITS = 96
_REFERENCE_LOG_CENTER = 1 << 37
_ODD_LCM = 45_045


@lru_cache(maxsize=1)
def reference_counts() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Load the authors' z16/z32 count rows from the pinned local extract."""
    raw = (DATA / "rc4_reference_z16_z32.tsv").read_bytes()
    if sha256(raw).hexdigest() != REFERENCE_TABLE_SHA256:
        raise ValueError("RC4 reference table hash mismatch")
    rows = {Z16_INDEX: [None] * 256, Z32_INDEX: [None] * 256}
    for line in raw.decode("ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        position_text, value_text, count_text = line.split("\t")
        position, value, count = map(int, (position_text, value_text, count_text))
        if position not in rows or not 0 <= value < 256 or count <= 0:
            raise ValueError("Invalid RC4 reference table row")
        if rows[position][value] is not None:
            raise ValueError("Duplicate RC4 reference table row")
        rows[position][value] = count
    if any(value is None for row in rows.values() for value in row):
        raise ValueError("Incomplete RC4 reference table")
    if any(sum(row) != 1 << 45 for row in rows.values()):
        raise ValueError("RC4 reference table total mismatch")
    return tuple(rows[Z16_INDEX]), tuple(rows[Z32_INDEX])


def reference_observed_guard(row: tuple[int, ...]) -> bool:
    """Check the fresh-table bounds used by the selective Lean theorem.

    This is an observable histogram check, not proof that a fixed table
    came from independent uniform keys or that a rejected draw is rare.
    """
    if len(row) != 256 or any(type(count) is not int or count < 0 for count in row):
        raise ValueError("RC4 reference guard needs 256 nonnegative counts")
    if sum(row) != 1 << 45 or min(row) < 137_209_261_181 or max(row) > 142_391_746_746:
        return False
    mode = max(range(256), key=row.__getitem__)
    if (
        row[mode] - max(row[value] for value in range(256) if value != mode)
        < 2_592_348_203
    ):
        return False
    return all(
        sum(abs(row[value ^ shift] - row[value]) for value in range(256))
        <= 82_427_965_852
        for shift in range(256)
    )


def reference_likelihood_byte(
    ciphertext_counts: tuple[int, ...], reference: tuple[int, ...]
) -> int:
    """Full-bin fixed-reference log score; numerical certification is pending."""
    if len(ciphertext_counts) != 256 or len(reference) != 256:
        raise ValueError("RC4 reference scorer needs two 256-bin histograms")
    if min(ciphertext_counts) < 0 or min(reference) <= 0:
        raise ValueError(
            "RC4 reference scorer needs nonnegative samples and positive weights"
        )
    # Subtract the common log(2^37) before accumulation. Every candidate
    # uses the same sample total, so this improves float resolution without
    # changing the ideal ranking.
    weights = tuple(log(count / (1 << 37)) for count in reference)
    return max(
        range(256),
        key=lambda candidate: sum(
            ciphertext_counts[value ^ candidate] * weights[value]
            for value in range(256)
        ),
    )


def _floor_div(numerator: int, denominator: int) -> int:
    if denominator <= 0:
        raise ValueError("Positive denominator required")
    return numerator // denominator


def reference_integer_weight(count: int) -> int:
    """Floor 2^96 times eight terms of the centered log series.

    The denominator 45045 is divisible by every odd 1, 3, ..., 15.
    All operations are exact integers; Lean bounds the series remainder.
    """
    if count <= 0:
        raise ValueError("Reference count must be positive")
    numerator = count - _REFERENCE_LOG_CENTER
    denominator = count + _REFERENCE_LOG_CENTER
    polynomial_numerator = 2 * sum(
        (_ODD_LCM // odd)
        * _power_manual(numerator, odd)
        * _power_manual(denominator, 15 - odd)
        for odd in range(1, 16, 2)
    )
    polynomial_denominator = _ODD_LCM * _power_manual(denominator, 15)
    return _floor_div(
        polynomial_numerator << REFERENCE_LOG_SCALE_BITS, polynomial_denominator
    )


@lru_cache(maxsize=2)
def _reference_integer_weights(reference: tuple[int, ...]) -> tuple[int, ...]:
    if len(reference) != 256:
        raise ValueError("RC4 reference scorer needs 256 weights")
    return tuple(reference_integer_weight(count) for count in reference)


def reference_integer_likelihood_byte(
    ciphertext_counts: tuple[int, ...], reference: tuple[int, ...]
) -> int:
    """Rank all XOR shifts with an exact integer approximation to log(q)."""
    return reference_integer_likelihood_margin(ciphertext_counts, reference)[0]


def reference_integer_likelihood_margin(
    ciphertext_counts: tuple[int, ...], reference: tuple[int, ...]
) -> tuple[int, int]:
    """Return the first winning byte and its exact gap over every rival."""
    if len(ciphertext_counts) != 256 or min(ciphertext_counts) < 0:
        raise ValueError("RC4 reference scorer needs 256 nonnegative bins")
    weights = _reference_integer_weights(reference)
    scores = tuple(
        sum(
            ciphertext_counts[value ^ candidate] * weights[value]
            for value in range(256)
        )
        for candidate in range(256)
    )
    winner = max(range(256), key=scores.__getitem__)
    runner_up = max(
        scores[candidate] for candidate in range(256) if candidate != winner
    )
    return winner, scores[winner] - runner_up


def reference_integer_likelihood_margin_manual(
    ciphertext_counts: tuple[int, ...], reference: tuple[int, ...]
) -> tuple[int, int]:
    """Explicit score, first-maximum and runner-up folds for the proof route."""
    if len(ciphertext_counts) != 256:
        raise ValueError("RC4 reference scorer needs 256 nonnegative bins")
    for count in ciphertext_counts:
        if type(count) is not int or count < 0:
            raise ValueError("RC4 reference scorer needs 256 nonnegative bins")
    weights = _reference_integer_weights(reference)
    scores = [0] * 256
    winner = 0
    for candidate in range(256):
        for value in range(256):
            scores[candidate] += ciphertext_counts[value ^ candidate] * weights[value]
        if scores[candidate] > scores[winner]:
            winner = candidate
    runner_up = scores[1 if winner == 0 else 0]
    for rival in range(256):
        if rival != winner and scores[rival] > runner_up:
            runner_up = scores[rival]
    return winner, scores[winner] - runner_up


def rc4(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 key must be nonempty")
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    output = bytearray(len(data))
    i = j = 0
    for offset, value in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        output[offset] = value ^ state[(state[i] + state[j]) & 0xFF]
    return bytes(output)


def ksa_first_pivots(key: bytes) -> bytes:
    """The first 16 KSA swap indices of one 128-bit key.

    These jointly uniform coordinates are exact; later KSA rounds reuse the
    same key bytes and must not draw new pivots.
    """
    if len(key) != 16:
        raise ValueError("RC4 pivot coordinates require a 16-byte key")
    state = list(range(256))
    j = 0
    pivots = bytearray(16)
    for i in range(16):
        j = (j + state[i] + key[i]) & 0xFF
        pivots[i] = j
        state[i], state[j] = state[j], state[i]
    return bytes(pivots)


def key_from_ksa_first_pivots(pivots: bytes) -> bytes:
    """Invert the exact first-16-pivot coordinates, as proved in Lean."""
    if len(pivots) != 16:
        raise ValueError("RC4 pivot coordinates require 16 swap indices")
    state = list(range(256))
    key = bytearray(16)
    j = 0
    for i, pivot in enumerate(pivots):
        key[i] = (pivot - j - state[i]) & 0xFF
        j = pivot
        state[i], state[j] = state[j], state[i]
    return bytes(key)


class Rc4CookieOracle:
    def __init__(self, secret: bytes = COOKIE, entropy: Entropy | None = None):
        self._secret = bytes(secret)
        self._entropy = entropy or SecureEntropy()
        self.queries = 0

    def encrypt(self, request: bytes) -> bytes:
        self.queries += 1
        return rc4(request + self._secret, self._entropy.bytes(16))


def collect_modes(
    oracle: Rc4CookieOracle, *, sample_count: int, length: int
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Collect actual RC4 ciphertext modes at z16 and z32."""
    first, second = collect_histograms(oracle, sample_count=sample_count, length=length)
    return (
        tuple(_mode_and_margin(histogram)[0] for histogram in first),
        tuple(_mode_and_margin(histogram)[0] for histogram in second),
    )


def collect_histograms(
    oracle: Rc4CookieOracle, *, sample_count: int, length: int
) -> tuple[tuple[tuple[int, ...], ...], tuple[tuple[int, ...], ...]]:
    """Keep counts so recovery can carry a data-dependent confidence proof."""
    if sample_count < 1:
        raise ValueError("Sample count must be positive")
    if not 1 <= length <= 32:
        raise ValueError("z16/z32 alignment supports cookie lengths 1 through 32")
    z16_counts, z32_counts = [], []
    for index in range(min(16, length)):
        prefix = b"A" * (Z16_INDEX - index)
        first, second = [0] * 256, [0] * 256
        for _ in range(sample_count):
            ciphertext = oracle.encrypt(prefix)
            first[ciphertext[Z16_INDEX]] += 1
            if index < length - 16:
                second[ciphertext[Z32_INDEX]] += 1
        z16_counts.append(tuple(first))
        if index < length - 16:
            z32_counts.append(tuple(second))
    return tuple(z16_counts), tuple(z32_counts)


def _mode_and_margin(histogram: tuple[int, ...]) -> tuple[int, int]:
    if len(histogram) != 256:
        raise ValueError("RC4 histogram needs 256 byte counts")
    winner = max(range(256), key=histogram.__getitem__)
    runner_up = max(histogram[value] for value in range(256) if value != winner)
    return winner, histogram[winner] - runner_up


def likelihood_byte(
    ciphertext_counts: tuple[int, ...], keystream_counts: tuple[int, ...]
) -> int:
    """Paper Algorithm 4, with one calibration pseudocount per byte.

    The multinomial coefficient and normalization are the same for every
    candidate, so only the XOR-shifted log-likelihood needs scoring. This
    is an exploratory estimator until calibration and RC4 separation are
    included in a total-failure certificate.
    """
    if len(ciphertext_counts) != 256 or len(keystream_counts) != 256:
        raise ValueError("RC4 likelihood needs two 256-bin histograms")
    if min(ciphertext_counts) < 0 or min(keystream_counts) < 0:
        raise ValueError("RC4 histogram counts must be nonnegative")
    if not any(ciphertext_counts) or not any(keystream_counts):
        raise ValueError("RC4 likelihood needs sampled histograms")
    log_weights = tuple(log1p(count) for count in keystream_counts)
    return max(
        range(256),
        key=lambda candidate: sum(
            ciphertext_counts[value ^ candidate] * log_weights[value]
            for value in range(256)
        ),
    )


def _power_manual(base: int, exponent: int) -> int:
    """Non-library exponentiation by squaring for the exact reference route."""
    result = 1
    while exponent:
        if exponent & 1:
            result *= base
        base *= base
        exponent >>= 1
    return result


def likelihood_byte_exact(
    ciphertext_counts: tuple[int, ...], keystream_counts: tuple[int, ...]
) -> int:
    """Rank the same smoothed likelihoods with exact integer products.

    This reference route is intended for small histograms: the product has
    Θ(number of samples) bits and is impractical at attack-scale counts.
    The multinomial and normalization factors cancel between candidates.
    """
    if len(ciphertext_counts) != 256 or len(keystream_counts) != 256:
        raise ValueError("RC4 likelihood needs two 256-bin histograms")
    if min(ciphertext_counts) < 0 or min(keystream_counts) < 0:
        raise ValueError("RC4 histogram counts must be nonnegative")
    if not any(ciphertext_counts) or not any(keystream_counts):
        raise ValueError("RC4 likelihood needs sampled histograms")

    def score(candidate: int) -> int:
        product = 1
        for value, count in enumerate(keystream_counts):
            exponent = ciphertext_counts[value ^ candidate]
            if exponent:
                product *= _power_manual(count + 1, exponent)
        return product

    return max(range(256), key=score)


def correlation_byte(
    ciphertext_counts: tuple[int, ...], keystream_counts: tuple[int, ...]
) -> int:
    """All-bin cross-correlation with exact integer arithmetic.

    This two-sample estimator uses the calibration histogram directly. Its
    population gap is half the squared distance between the true keystream
    distribution and a wrong XOR shift. A sample-count certificate is not
    attached yet, so the result is exploratory.
    """
    if len(ciphertext_counts) != 256 or len(keystream_counts) != 256:
        raise ValueError("RC4 correlation needs two 256-bin histograms")
    if min(ciphertext_counts) < 0 or min(keystream_counts) < 0:
        raise ValueError("RC4 histogram counts must be nonnegative")
    if not any(ciphertext_counts) or not any(keystream_counts):
        raise ValueError("RC4 correlation needs sampled histograms")
    return max(
        range(256),
        key=lambda candidate: sum(
            ciphertext_counts[value ^ candidate] * keystream_counts[value]
            for value in range(256)
        ),
    )


def correlation_is_certified(
    ciphertext_counts: tuple[int, ...],
    keystream_counts: tuple[int, ...],
    *,
    radius: Fraction,
) -> bool:
    """Fixed-sample, data-dependent certificate for the correlation winner.

    With 32 histograms of 256 bins, Hoeffding and a union bound make all
    bin errors at most ``radius`` except with probability at most 2^-128
    when ``n * radius**2 >= 71``. On that event a wrong candidate can beat
    the true byte by at most ``4 * radius`` in normalized score. This tests
    the observed margin against every rival, including a data-chosen winner.
    It does not ensure that a given finite run will pass the certificate.
    """
    if not isinstance(radius, Fraction):
        raise TypeError("Use an exact fractions.Fraction radius")
    if not 0 < radius <= 1:
        raise ValueError("Use a radius in (0, 1]")
    if len(ciphertext_counts) != 256 or len(keystream_counts) != 256:
        raise ValueError("RC4 correlation needs two 256-bin histograms")
    if min(ciphertext_counts) < 0 or min(keystream_counts) < 0:
        raise ValueError("RC4 histogram counts must be nonnegative")
    n = sum(ciphertext_counts)
    if n < 1 or sum(keystream_counts) != n:
        raise ValueError("RC4 histograms need equal positive sample counts")
    a, d = radius.numerator, radius.denominator
    if n * a * a < 71 * d * d:
        return False
    scores = [
        sum(
            ciphertext_counts[value ^ candidate] * keystream_counts[value]
            for value in range(256)
        )
        for candidate in range(256)
    ]
    winner = max(range(256), key=scores.__getitem__)
    runner_up = max(
        scores[candidate] for candidate in range(256) if candidate != winner
    )
    return (scores[winner] - runner_up) * d > 4 * a * n * n


def recover_from_correlation(
    z16_counts: tuple[tuple[int, ...], ...],
    z32_counts: tuple[tuple[int, ...], ...],
    key16: tuple[int, ...],
    key32: tuple[int, ...],
    length: int,
) -> bytes:
    """Apply exact all-bin correlation at both aligned RC4 positions."""
    if not 1 <= length <= 32 or len(z16_counts) < min(16, length):
        raise ValueError("Insufficient z16 histograms")
    if len(z32_counts) < max(0, length - 16):
        raise ValueError("Insufficient z32 histograms")
    return bytes(
        [correlation_byte(z16_counts[index], key16) for index in range(min(16, length))]
        + [
            correlation_byte(z32_counts[index], key32)
            for index in range(max(0, length - 16))
        ]
    )


def recover_from_likelihood(
    z16_counts: tuple[tuple[int, ...], ...],
    z32_counts: tuple[tuple[int, ...], ...],
    key16: tuple[int, ...],
    key32: tuple[int, ...],
    length: int,
) -> bytes:
    """Apply the full 256-bin estimator at both aligned RC4 positions."""
    if not 1 <= length <= 32 or len(z16_counts) < min(16, length):
        raise ValueError("Insufficient z16 histograms")
    if len(z32_counts) < max(0, length - 16):
        raise ValueError("Insufficient z32 histograms")
    return bytes(
        [likelihood_byte(z16_counts[index], key16) for index in range(min(16, length))]
        + [
            likelihood_byte(z32_counts[index], key32)
            for index in range(max(0, length - 16))
        ]
    )


def recover_from_reference(
    z16_counts: tuple[tuple[int, ...], ...],
    z32_counts: tuple[tuple[int, ...], ...],
    length: int,
) -> bytes:
    """Use the pinned published distribution without a calibration run."""
    if not 1 <= length <= 32 or len(z16_counts) < min(16, length):
        raise ValueError("Insufficient z16 histograms")
    if len(z32_counts) < max(0, length - 16):
        raise ValueError("Insufficient z32 histograms")
    key16, key32 = reference_counts()
    return bytes(
        [
            reference_integer_likelihood_byte(z16_counts[index], key16)
            for index in range(min(16, length))
        ]
        + [
            reference_integer_likelihood_byte(z32_counts[index], key32)
            for index in range(max(0, length - 16))
        ]
    )


def calibrate_keystream(
    oracle: Rc4CookieOracle, sample_count: int
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Measure z16/z32 under the victim's own fresh-key distribution."""
    if sample_count < 1:
        raise ValueError("Sample count must be positive")
    first, second = [0] * 256, [0] * 256
    for _ in range(sample_count):
        stream = oracle.encrypt(bytes(32))
        first[stream[Z16_INDEX]] += 1
        second[stream[Z32_INDEX]] += 1
    return tuple(first), tuple(second)


def mode_is_certified(
    histogram: tuple[int, ...],
    *,
    comparisons: int,
    security_bits: int = SECURITY_BITS,
) -> bool:
    """Fixed-sample Hoeffding/union certificate with exact integer arithmetic.

    Every possible ordered winner/competitor pair is included, since the
    empirical winner is chosen from the same samples. We use e^-x <= 2^-x,
    making this threshold conservative and avoiding floating-point rounding.
    """
    samples = sum(histogram)
    if samples < 1 or comparisons < 1 or security_bits < 0:
        raise ValueError("Invalid empirical confidence parameters")
    _, margin = _mode_and_margin(histogram)
    exponent = security_bits + (comparisons - 1).bit_length()
    return margin > 0 and margin * margin >= 2 * samples * exponent


def recover_from_modes(
    z16_modes: tuple[int, ...],
    z32_modes: tuple[int, ...],
    length: int,
    *,
    z16_bias: int = Z16_BIAS,
    z32_bias: int = Z32_BIAS,
) -> bytes:
    if not 1 <= length <= 32 or len(z16_modes) < min(16, length):
        raise ValueError("Insufficient z16 modes")
    output = bytearray(length)
    for index in range(min(16, length)):
        output[index] = z16_modes[index] ^ z16_bias
    for offset in range(max(0, length - 16)):
        if offset >= len(z32_modes):
            raise ValueError("Insufficient z32 modes")
        output[offset + 16] = z32_modes[offset] ^ z32_bias
    return bytes(output)


def hoeffding_sample_budget(
    recovered_bytes: int,
    *,
    minimum_gap: Fraction,
    security_bits: int = SECURITY_BITS,
) -> int:
    """Exact conditional budget for the uncertified mode-only candidate.

    The gap is the smallest probability advantage of the target keystream
    value over every competitor at both measured positions. Each recovered
    byte requires one histogram; z16 and, when used, z32 need independent
    calibration histograms too. The dyadic Hoeffding bound uses only integer
    arithmetic, so a floating-point logarithm cannot round the budget down.
    This bounds choosing a wrong mode if a strict gap is supplied. It does not
    ensure the empirical certificate passes. No RC4 gap is established here.
    """
    if not isinstance(minimum_gap, Fraction):
        raise TypeError("Use an exact fractions.Fraction gap")
    if not 1 <= recovered_bytes <= 32 or security_bits < 0 or not 0 < minimum_gap <= 1:
        raise ValueError("Use 1–32 bytes, valid bits, and a gap in (0, 1]")
    histograms = recovered_bytes + (1 if recovered_bytes <= 16 else 2)
    comparisons = histograms * 255
    exponent = security_bits + (comparisons - 1).bit_length()
    numerator = 2 * exponent * minimum_gap.denominator**2
    denominator = minimum_gap.numerator**2
    return (numerator + denominator - 1) // denominator


def total_failure_sample_budget(
    recovered_bytes: int,
    *,
    minimum_gap: Fraction,
    security_bits: int = SECURITY_BITS,
) -> int:
    """Conservative exact budget for wrong certification *and* exhaustion.

    Half the probability allowance goes to each failure event. The returned
    count assumes the supplied gap holds against every rival byte in every
    cookie and calibration histogram. It is not a claim about actual RC4.
    """
    if not isinstance(minimum_gap, Fraction):
        raise TypeError("Use an exact fractions.Fraction gap")
    if not 1 <= recovered_bytes <= 32 or security_bits < 0 or not 0 < minimum_gap <= 1:
        raise ValueError("Use 1–32 bytes, valid bits, and a gap in (0, 1]")
    histograms = recovered_bytes + (1 if recovered_bytes <= 16 else 2)
    comparisons = histograms * 256 * 255
    exponent = security_bits + 1 + (comparisons - 1).bit_length()
    numerator = minimum_gap.numerator
    denominator = minimum_gap.denominator
    sufficient = 8 * exponent * denominator**2 + 4 * numerator * denominator
    return (sufficient - 1) // numerator**2 + 1


def correlation_sample_budget(minimum_gap: Fraction) -> int:
    """Conservative 30-byte wrong-answer budget for exact correlation.

    The gap is the minimum population score advantage over every nonzero
    XOR shift at z16 and z32. Its value for uniform 128-bit RC4 keys remains
    unproved. This bound excludes resource exhaustion and RNG failure.
    """
    if not isinstance(minimum_gap, Fraction):
        raise TypeError("Use an exact fractions.Fraction gap")
    if not 0 < minimum_gap <= 1:
        raise ValueError("Use a correlation gap in (0, 1]")
    numerator = 32 * (SECURITY_BITS + 14) * minimum_gap.denominator**2
    return numerator // minimum_gap.numerator**2 + 1


def correlation_total_failure_budget(minimum_gap: Fraction) -> int:
    """Conditional 17-run count for wrong output *and* no certificate.

    For a true minimum z16/z32 population correlation gap ``g``, use this
    count per run and a predeclared certificate radius ``g / 16``. The
    uniform-key RC4 gap itself has not been established.
    """
    if not isinstance(minimum_gap, Fraction):
        raise TypeError("Use an exact fractions.Fraction gap")
    if not 0 < minimum_gap <= 1:
        raise ValueError("Use a correlation gap in (0, 1]")
    return 18176 * minimum_gap.denominator**2 // minimum_gap.numerator**2 + 1


@dataclass(frozen=True)
class BiasResult:
    recovered: bytes | None
    candidate: bytes | None
    sample_budget_per_alignment: int | None
    alignments: int
    oracle_queries: int
    calibrated_keystream_modes: tuple[int, int] | None
    certified_empirically: bool
    reference_margins: tuple[int, ...] | None = None


def solve(
    *,
    sample_count: int = 0,
    oracle: Rc4CookieOracle | None = None,
    minimum_gap: Fraction | None = None,
    estimator: str = "mode",
    correlation_radius: Fraction | None = None,
) -> BiasResult:
    """Collect real evidence when requested; zero samples reports cost only."""
    # RFC 6229 checks both key scheduling and the z16/z32 positions used here.
    vector = rc4(bytes(32), bytes(range(1, 17)))
    if vector.hex() != (
        "9ac7cc9a609d1ef7b2932899cde41b975248c4959014126a6e8a84f11d1a9e1c"
    ):
        raise ValueError("RC4 implementation failed the RFC 6229 vector")
    if sample_count < 0:
        raise ValueError("Sample count cannot be negative")
    if estimator not in ("mode", "likelihood", "correlation", "reference"):
        raise ValueError("Unknown RC4 estimator")
    if estimator != "mode" and minimum_gap is not None:
        raise ValueError("The mode-gap budget does not certify this estimator")
    if estimator != "correlation" and correlation_radius is not None:
        raise ValueError("The correlation radius applies only to that estimator")
    if oracle is None:
        oracle = Rc4CookieOracle()
    length = len(oracle.encrypt(b""))
    budget = (
        REFERENCE_CONDITIONAL_SAMPLE_BUDGET
        if estimator == "reference"
        else None
        if minimum_gap is None
        else total_failure_sample_budget(length, minimum_gap=minimum_gap)
    )
    if sample_count == 0:
        return BiasResult(
            None, None, budget, min(16, length), oracle.queries, None, False
        )
    first, second = collect_histograms(oracle, sample_count=sample_count, length=length)
    if estimator == "reference":
        key16, key32 = reference_counts()
    else:
        key16, key32 = calibrate_keystream(oracle, sample_count)
    bias16 = _mode_and_margin(key16)[0]
    bias32 = _mode_and_margin(key32)[0]
    modes = (
        tuple(_mode_and_margin(histogram)[0] for histogram in first),
        tuple(_mode_and_margin(histogram)[0] for histogram in second),
    )
    required = (*first, *second, key16)
    if length > 16:
        required += (key32,)
    comparisons = len(required) * 256 * 255
    if estimator == "mode":
        candidate = recover_from_modes(*modes, length, z16_bias=bias16, z32_bias=bias32)
    elif estimator == "likelihood":
        candidate = recover_from_likelihood(first, second, key16, key32, length)
    elif estimator == "reference":
        candidate = recover_from_reference(first, second, length)
    else:
        candidate = recover_from_correlation(first, second, key16, key32, length)
    planned_margin = (
        0
        if minimum_gap is None
        else sample_count * minimum_gap.numerator // (2 * minimum_gap.denominator)
    )
    mode_certified = estimator == "mode" and all(
        mode_is_certified(
            histogram, comparisons=comparisons, security_bits=SECURITY_BITS + 1
        )
        and _mode_and_margin(histogram)[1] >= planned_margin
        for histogram in required
    )
    correlation_certified = (
        estimator == "correlation"
        and correlation_radius is not None
        and all(
            correlation_is_certified(
                histogram, key16 if index < 16 else key32, radius=correlation_radius
            )
            for index, histogram in enumerate((*first, *second))
        )
    )
    certified = mode_certified or correlation_certified
    reference_margins = None
    if estimator == "reference":
        reference_margins = tuple(
            reference_integer_likelihood_margin(histogram, key16)[1]
            for histogram in first
        ) + tuple(
            reference_integer_likelihood_margin(histogram, key32)[1]
            for histogram in second
        )
    return BiasResult(
        candidate if certified else None,
        candidate,
        budget,
        min(16, length),
        oracle.queries,
        None if estimator == "reference" else (bias16, bias32),
        certified,
        reference_margins,
    )


def challenge56() -> bool:
    """Check the RC4 core and estimator setup; full recovery remains pending."""
    result = solve()
    return (
        result.recovered is None
        and result.sample_budget_per_alignment is None
        and hoeffding_sample_budget(30, minimum_gap=Fraction(7, 160_000))
        == 147_330_612_245
        and total_failure_sample_budget(30, minimum_gap=Fraction(7, 160_000))
        == 626_938_866_939
    )


def main() -> None:
    solve()
    example_budget = total_failure_sample_budget(30, minimum_gap=Fraction(7, 160_000))
    print("RC4 cookie recovery: awaiting real oracle samples")
    print(
        "Conditional total-failure 2^-128 budget if the bias gap is 7/160000: "
        f"{example_budget:,} samples per alignment"
    )


if __name__ == "__main__":
    main()
