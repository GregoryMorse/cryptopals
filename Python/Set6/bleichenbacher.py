"""Bleichenbacher's adaptive PKCS#1 v1.5 interval-narrowing attack."""

from collections.abc import Callable
from dataclasses import dataclass, field
from math import gcd

from Python.Set5.arithmetic import extended_gcd, invmod, modexp
from Python.Set5.Solution5_39 import RsaPublicKey
from Python.Set6.rsa import RsaKeyPair, ceil_div

Interval = tuple[int, int]


class Pkcs1PrefixOracle:
    """Reveal only whether RSA decryption starts with the bytes 00 02."""

    def __init__(self, key: RsaKeyPair, *, manual: bool = False):
        self.public = key.public
        self._key = key
        self.queries = 0
        self._manual = manual

    def is_conforming(self, ciphertext: int) -> bool:
        if not 0 <= ciphertext < self.public.modulus:
            raise ValueError("Ciphertext must be a canonical RSA representative")
        self.queries += 1
        if self._manual:
            block = self._key.encode_block_manual(
                self._key.private_transform_manual(ciphertext)
            )
        else:
            block = self._key.encode_block(self._key.private_transform(ciphertext))
        return block[:2] == b"\x00\x02"


@dataclass(frozen=True)
class BleichenbacherResult:
    plaintext: int
    queries: int
    rounds: int
    maximum_intervals: int
    blinding_factor: int


@dataclass(frozen=True)
class SearchBand:
    phase: str
    first: int
    last: int
    accepted: int | None
    quotient: int | None = None


@dataclass(frozen=True)
class RefinementStep:
    multiplier: int
    before: tuple[Interval, ...]
    after: tuple[Interval, ...]
    queries: int


@dataclass
class BleichenbacherTrace:
    """Public attacker observations; no private exponent or oracle plaintext."""

    initial_queries: int = 0
    blinding_factor: int = 0
    bands: list[SearchBand] = field(default_factory=list)
    rounds: list[RefinementStep] = field(default_factory=list)


def merge_intervals(intervals: list[Interval]) -> list[Interval]:
    """Return the union as ordered, disjoint inclusive intervals."""
    if not intervals:
        return []
    if any(lower > upper for lower, upper in intervals):
        raise ValueError("Interval endpoints are reversed")
    ordered = sorted(intervals)
    merged = [ordered[0]]
    for lower, upper in ordered[1:]:
        previous_lower, previous_upper = merged[-1]
        if lower <= previous_upper + 1:
            merged[-1] = (previous_lower, max(previous_upper, upper))
        else:
            merged.append((lower, upper))
    return merged


def merge_intervals_manual(intervals: list[Interval]) -> list[Interval]:
    """Insertion-sort and union, with no collection sorting helper."""
    ordered: list[Interval] = []
    for lower, upper in intervals:
        if lower > upper:
            raise ValueError("Interval endpoints are reversed")
        position = len(ordered)
        while position and ordered[position - 1] > (lower, upper):
            position -= 1
        ordered.insert(position, (lower, upper))
    merged: list[Interval] = []
    for lower, upper in ordered:
        if merged and lower <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], upper))
        else:
            merged.append((lower, upper))
    return merged


def _search(
    public: RsaPublicKey,
    ciphertext: int,
    oracle: Callable[[int], bool],
    first: int,
    *,
    phase: str = "first",
    trace: BleichenbacherTrace | None = None,
) -> int:
    candidate = first
    while True:
        chosen = ciphertext * modexp(candidate, public.exponent, public.modulus)
        if oracle(chosen % public.modulus):
            if trace is not None:
                trace.bands.append(SearchBand(phase, first, candidate, candidate))
            return candidate
        candidate += 1


def _floor_sum_euclid(count: int, modulus: int, slope: int, offset: int) -> int:
    """Sum floor((slope * index + offset) / modulus) without a scan."""
    total = 0
    while modulus:
        slope_quotient, reduced_slope = divmod(slope, modulus)
        offset_quotient, reduced_offset = divmod(offset, modulus)
        total += slope_quotient * (count * (count - 1) // 2)
        total += offset_quotient * count
        if not reduced_slope:
            return total
        numerator = reduced_slope * count + reduced_offset
        count, offset = divmod(numerator, modulus)
        modulus, slope = reduced_slope, modulus
    return total


def _quotient_pair_prefix(
    stop: int, lower: int, upper: int, modulus: int, b: int
) -> int:
    """Count integer multipliers in quotient windows below ``stop``."""
    return (
        _floor_sum_euclid(stop, lower, modulus, 3 * b - 1)
        + stop
        - _floor_sum_euclid(stop, upper, modulus, 2 * b + upper - 1)
    )


def _first_nonempty_quotient(
    lower: int, upper: int, modulus: int, b: int, first: int
) -> int:
    """Try nearby windows, then skip a long gap with Euclidean bisection."""
    for quotient in range(first, first + 8):
        low = (2 * b + quotient * modulus + upper - 1) // upper
        high = (3 * b - 1 + quotient * modulus) // lower
        if low <= high:
            return quotient
    first += 8
    left, right = first, first + 3 * b
    prefix = _quotient_pair_prefix(left, lower, upper, modulus, b)
    while left + 1 < right:
        middle = left + (right - left) // 2
        if _quotient_pair_prefix(middle, lower, upper, modulus, b) == prefix:
            left = middle
        else:
            right = middle
    return left


def _refine(
    intervals: list[Interval],
    multiplier: int,
    modulus: int,
    b: int,
    *,
    manual: bool = False,
):
    narrowed: list[Interval] = []
    for lower, upper in intervals:
        first_r = ceil_div(lower * multiplier - (3 * b - 1), modulus)
        last_r = (upper * multiplier - 2 * b) // modulus
        for quotient in range(max(0, first_r), last_r + 1):
            candidate_lower = max(
                lower, ceil_div(2 * b + quotient * modulus, multiplier)
            )
            candidate_upper = min(upper, (3 * b - 1 + quotient * modulus) // multiplier)
            if candidate_lower <= candidate_upper:
                narrowed.append((candidate_lower, candidate_upper))
    return (merge_intervals_manual if manual else merge_intervals)(narrowed)


def recover_plaintext(
    public: RsaPublicKey,
    ciphertext: int,
    is_conforming: Callable[[int], bool],
    *,
    assume_conforming: bool,
    max_queries: int = 2_000_000,
    manual: bool = False,
    trace: BleichenbacherTrace | None = None,
) -> BleichenbacherResult:
    """Run the complete 1998 attack, including blinding and multiple intervals."""
    modulus = public.modulus
    if not 0 < ciphertext < modulus:
        raise ValueError("Ciphertext must be a nonzero canonical RSA representative")
    if max_queries < 1:
        raise ValueError("Positive oracle query budget required")
    if trace is not None and (trace.initial_queries or trace.bands or trace.rounds):
        raise ValueError("A fresh attack trace is required")
    width = (modulus.bit_length() + 7) // 8
    if manual:
        bits, value = 0, modulus
        while value:
            bits += 1
            value >>= 1
        width = (bits + 7) // 8
    if width < 11:
        raise ValueError("RSA modulus is too short for PKCS#1 v1.5 encryption")
    b = 1 << (8 * (width - 2))

    # A nonunit ciphertext publicly reveals one RSA factor. This branch is
    # outside the interval attack and needs no private-key service query.
    factor = (
        extended_gcd(ciphertext, modulus)[0] if manual else gcd(ciphertext, modulus)
    )
    if factor != 1:
        period = (factor - 1) * (modulus // factor - 1)
        plaintext = modexp(ciphertext, invmod(public.exponent, period), modulus)
        if modexp(plaintext, public.exponent, modulus) != ciphertext:
            raise ValueError("The public RSA key is not a two-prime key")
        if trace is not None:
            trace.blinding_factor = 1
        return BleichenbacherResult(plaintext, 0, 0, 0, 1)

    queries = 0

    def ask(candidate: int) -> bool:
        nonlocal queries
        if queries >= max_queries:
            raise ValueError("Padding-oracle query budget exhausted")
        queries += 1
        return is_conforming(candidate)

    if assume_conforming:
        if not ask(ciphertext):
            raise ValueError("The starting ciphertext is not PKCS-conforming")
        blinding_factor, blinded = 1, ciphertext
    else:
        blinding_factor = 2
        while True:
            coprime = (
                extended_gcd(blinding_factor, modulus)[0]
                if manual
                else gcd(blinding_factor, modulus)
            ) == 1
            if coprime:
                blinded = (
                    ciphertext
                    * modexp(blinding_factor, public.exponent, modulus)
                    % modulus
                )
                if ask(blinded):
                    break
            blinding_factor += 1

    intervals = [(2 * b, 3 * b - 1)]
    maximum_intervals = 1
    if trace is not None:
        trace.initial_queries = queries
        trace.blinding_factor = blinding_factor
    multiplier = _search(public, blinded, ask, ceil_div(modulus, 3 * b), trace=trace)
    rounds = 0

    while True:
        rounds += 1
        before = tuple(intervals) if trace is not None else ()
        intervals = _refine(intervals, multiplier, modulus, b, manual=manual)
        if trace is not None:
            trace.rounds.append(
                RefinementStep(multiplier, before, tuple(intervals), queries)
            )
        if not intervals:
            raise ValueError("A conforming response eliminated every interval")
        maximum_intervals = max(maximum_intervals, len(intervals))
        # A tiny remaining population can be checked against the public RSA
        # ciphertext without spending another oracle query. This also handles
        # several singleton intervals that the usual readout would keep searching.
        if sum(upper - lower + 1 for lower, upper in intervals) <= 3:
            for lower, upper in intervals:
                for candidate in range(lower, upper + 1):
                    if modexp(candidate, public.exponent, modulus) != blinded:
                        continue
                    unblinded = candidate * invmod(blinding_factor, modulus) % modulus
                    if modexp(unblinded, public.exponent, modulus) != ciphertext:
                        raise ValueError(
                            "Recovered representative does not re-encrypt correctly"
                        )
                    return BleichenbacherResult(
                        unblinded, queries, rounds, maximum_intervals, blinding_factor
                    )
            raise ValueError("No represented plaintext re-encrypts to the ciphertext")

        if len(intervals) > 1:
            multiplier = _search(
                public,
                blinded,
                ask,
                multiplier + 1,
                phase="multiple",
                trace=trace,
            )
            continue

        lower, upper = intervals[0]
        quotient = ceil_div(2 * (upper * multiplier - 2 * b), modulus)
        while True:
            next_quotient = _first_nonempty_quotient(lower, upper, modulus, b, quotient)
            if trace is not None:
                for skipped in range(quotient, next_quotient):
                    empty_first = ceil_div(2 * b + skipped * modulus, upper)
                    empty_last = (3 * b - 1 + skipped * modulus) // lower
                    if empty_first <= empty_last:
                        raise ArithmeticError(
                            "Quotient bisection skipped a feasible band"
                        )
                    trace.bands.append(
                        SearchBand("single", empty_first, empty_last, None, skipped)
                    )
            quotient = next_quotient
            first = ceil_div(2 * b + quotient * modulus, upper)
            last = (3 * b - 1 + quotient * modulus) // lower
            for candidate in range(first, last + 1):
                chosen = blinded * modexp(candidate, public.exponent, modulus) % modulus
                if ask(chosen):
                    if trace is not None:
                        trace.bands.append(
                            SearchBand("single", first, last, candidate, quotient)
                        )
                    multiplier = candidate
                    break
            else:
                if trace is not None:
                    trace.bands.append(
                        SearchBand("single", first, last, None, quotient)
                    )
                quotient += 1
                continue
            break


def recover_plaintext_manual(
    public: RsaPublicKey,
    ciphertext: int,
    is_conforming: Callable[[int], bool],
    *,
    assume_conforming: bool,
    max_queries: int = 2_000_000,
    trace: BleichenbacherTrace | None = None,
) -> BleichenbacherResult:
    return recover_plaintext(
        public,
        ciphertext,
        is_conforming,
        assume_conforming=assume_conforming,
        max_queries=max_queries,
        manual=True,
        trace=trace,
    )
