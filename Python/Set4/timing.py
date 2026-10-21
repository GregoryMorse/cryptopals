"""Local HMAC timing lab, virtual clock and callback-only byte recovery."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from hmac import compare_digest
from statistics import median_low

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set4.hashes import SHA1, sha1_digest_manual


def hmac_sha1(key: bytes, message: bytes) -> bytes:
    normalized = SHA1.digest(key) if len(key) > 64 else key
    block = normalized.ljust(64, b"\0")
    inner = bytes(byte ^ 0x36 for byte in block)
    outer = bytes(byte ^ 0x5C for byte in block)
    return SHA1.digest(outer + SHA1.digest(inner + message))


def hmac_sha1_manual(key: bytes, message: bytes) -> bytes:
    normalized = sha1_digest_manual(key) if len(key) > 64 else key
    block = bytearray(64)
    for index in range(len(normalized)):
        block[index] = normalized[index]
    inner = bytearray(64)
    outer = bytearray(64)
    for index in range(64):
        inner[index] = block[index] ^ 0x36
        outer[index] = block[index] ^ 0x5C
    return sha1_digest_manual(bytes(outer) + sha1_digest_manual(bytes(inner) + message))


def insecure_compare(
    expected: bytes, signature: bytes, delay_us: int, wait: Callable[[int], None]
) -> bool:
    if delay_us < 0:
        raise ValueError("Delay must be nonnegative")
    if len(expected) != len(signature):
        return False
    for correct, candidate in zip(expected, signature, strict=True):
        if correct != candidate:
            return False
        wait(delay_us)
    return True


class HmacTimingService:
    """The file argument is a UTF-8 string to authenticate, never a disk path."""

    def __init__(
        self,
        *,
        key: bytes | None = None,
        delay_us: int = 50_000,
        entropy: Entropy | None = None,
    ):
        if delay_us < 0:
            raise ValueError("Delay must be nonnegative")
        self._key = (
            bytes(key) if key is not None else (entropy or SecureEntropy()).bytes(32)
        )
        self.delay_us = delay_us
        self._tags: dict[str, bytes] = {}
        self._manual_tags: dict[str, bytes] = {}

    def _tag(self, file: str) -> bytes:
        if file not in self._tags:
            self._tags[file] = hmac_sha1(self._key, file.encode("utf-8"))
        return self._tags[file]

    def _tag_manual(self, file: str) -> bytes:
        if file not in self._manual_tags:
            self._manual_tags[file] = hmac_sha1_manual(self._key, file.encode("utf-8"))
        return self._manual_tags[file]

    def verify_manual(
        self, file: str, signature: bytes, wait: Callable[[int], None]
    ) -> bool:
        return insecure_compare(self._tag_manual(file), signature, self.delay_us, wait)

    def secure_verify_manual(self, file: str, signature: bytes) -> bool:
        expected = self._tag_manual(file)
        if len(expected) != len(signature):
            return False
        difference = 0
        for index in range(len(expected)):
            difference |= expected[index] ^ signature[index]
        return difference == 0

    def verify(self, file: str, signature: bytes, wait: Callable[[int], None]) -> bool:
        return insecure_compare(self._tag(file), signature, self.delay_us, wait)

    def secure_verify(self, file: str, signature: bytes) -> bool:
        return compare_digest(self._tag(file), signature)


@dataclass(frozen=True)
class TimingMeasurement:
    accepted: bool
    elapsed_us: int


class FixtureNoise:
    """Bounded ordinary jitter, occasional positive outliers and slow drift."""

    def __init__(
        self,
        seed: bytes,
        *,
        jitter_us: int = 4000,
        outlier_us: int = 40_000,
        entropy: Entropy | None = None,
    ):
        if not 0 <= jitter_us <= (2**31 - 2) // 2 or outlier_us < 0:
            raise ValueError("Noise magnitudes must be bounded and nonnegative")
        self._entropy = entropy or FixtureEntropy(seed)
        self._jitter, self._outlier, self._calls = jitter_us, outlier_us, 0

    def __call__(self) -> int:
        self._calls += 1
        jitter = self._entropy.below(2 * self._jitter + 1) - self._jitter
        outlier = self._outlier if self._entropy.below(19) == 0 else 0
        return jitter + outlier + self._calls * 3


class VirtualTimingTransport:
    def __init__(
        self,
        service: HmacTimingService,
        file: str = "foo",
        *,
        noise: Callable[[], int] | None = None,
        manual: bool = False,
    ):
        self._service, self._file, self._noise = service, file, noise or (lambda: 0)
        self._manual = manual
        self.queries = 0

    def __call__(self, signature: bytes) -> TimingMeasurement:
        elapsed = 0

        def wait(duration: int) -> None:
            nonlocal elapsed
            elapsed += duration

        verify = self._service.verify_manual if self._manual else self._service.verify
        accepted = verify(self._file, signature, wait)
        self.queries += 1
        return TimingMeasurement(accepted, 10_000 + elapsed + self._noise())


def recover_signature(
    measure: Callable[[bytes], TimingMeasurement],
    *,
    samples: int = 1,
    paired: bool = False,
    entropy: Entropy | None = None,
    attempts: int = 1,
    on_scores: Callable[[int, int, tuple[int, ...]], None] | None = None,
    on_accept: Callable[[int, int, bytes], None] | None = None,
) -> bytes:
    """Rank all byte candidates; noisy mode uses randomized paired medians.

    The paired control toggles bit 7 of this byte. Prefix delay and slowly
    changing baseline cancel in the difference. Outliers are suppressed by
    the median. A final success response is required; failure is never a tag.
    """
    if samples < 1 or samples % 2 == 0 or attempts < 1:
        raise ValueError("Use a positive odd sample count and positive attempt count")
    source = entropy or FixtureEntropy(b"Timing attacker")
    for attempt in range(attempts):
        guess = bytearray(20)
        for position in range(20):
            scores: list[list[int]] = [[] for _ in range(256)]
            for _ in range(samples * (2 * attempt + 1)):
                order = list(range(256))
                for index in range(255, 0, -1):
                    other = source.below(index + 1)
                    order[index], order[other] = order[other], order[index]
                for candidate in order:
                    guess[position] = candidate
                    result = measure(bytes(guess))
                    if result.accepted:
                        if on_accept is not None:
                            on_accept(attempt, position, bytes(guess))
                        return bytes(guess)
                    value = result.elapsed_us
                    if paired:
                        guess[position] = candidate ^ 128
                        control = measure(bytes(guess))
                        if control.accepted:
                            if on_accept is not None:
                                on_accept(attempt, position, bytes(guess))
                            return bytes(guess)
                        value -= control.elapsed_us
                    scores[candidate].append(value)
            medians = tuple(median_low(values) for values in scores)
            if on_scores is not None:
                on_scores(attempt, position, medians)
            guess[position] = max(range(256), key=medians.__getitem__)
        if measure(bytes(guess)).accepted:
            if on_accept is not None:
                on_accept(attempt, 20, bytes(guess))
            return bytes(guess)
    raise ValueError(
        "Timing recovery failed; increase samples or reduce transport noise"
    )


def recover_signature_manual(
    measure: Callable[[bytes], TimingMeasurement],
) -> bytes:
    """Exhaustive byte ranking for the ideal positive-delay timing model."""
    guess = bytearray(20)
    for position in range(20):
        best_score = -1
        best_byte = 0
        for candidate in range(256):
            guess[position] = candidate
            result = measure(bytes(guess))
            if result.accepted:
                return bytes(guess)
            if result.elapsed_us > best_score:
                best_score = result.elapsed_us
                best_byte = candidate
        guess[position] = best_byte
    if measure(bytes(guess)).accepted:
        return bytes(guess)
    raise ValueError("Ideal timing recovery failed")


def median_manual(values: list[int]) -> int:
    if not values:
        raise ValueError("A median needs at least one sample")
    ordered = values.copy()
    for index in range(1, len(ordered)):
        value = ordered[index]
        slot = index
        while slot > 0 and ordered[slot - 1] > value:
            ordered[slot] = ordered[slot - 1]
            slot -= 1
        ordered[slot] = value
    return ordered[len(ordered) // 2]


def recover_signature_noisy_manual(
    measure: Callable[[bytes], TimingMeasurement],
    *,
    samples: int = 65,
    entropy: Entropy | None = None,
    attempts: int = 2,
    on_scores: Callable[[int, int, tuple[int, ...]], None] | None = None,
    on_accept: Callable[[int, int, bytes], None] | None = None,
) -> bytes:
    if samples < 1 or samples % 2 == 0 or attempts < 1:
        raise ValueError("Use a positive odd sample count and positive attempt count")
    source = entropy or FixtureEntropy(b"Timing attacker")
    for attempt in range(attempts):
        guess = bytearray(20)
        for position in range(20):
            scores: list[list[int]] = [[] for _ in range(256)]
            for _ in range(samples * (2 * attempt + 1)):
                order = list(range(256))
                for index in range(255, 0, -1):
                    other = source.below(index + 1)
                    order[index], order[other] = order[other], order[index]
                for candidate in order:
                    guess[position] = candidate
                    result = measure(bytes(guess))
                    if result.accepted:
                        if on_accept is not None:
                            on_accept(attempt, position, bytes(guess))
                        return bytes(guess)
                    guess[position] = candidate ^ 128
                    control = measure(bytes(guess))
                    if control.accepted:
                        if on_accept is not None:
                            on_accept(attempt, position, bytes(guess))
                        return bytes(guess)
                    scores[candidate].append(result.elapsed_us - control.elapsed_us)
            best_score = None
            best_byte = 0
            medians = []
            for candidate in range(256):
                score = median_manual(scores[candidate])
                medians.append(score)
                if best_score is None or score > best_score:
                    best_score = score
                    best_byte = candidate
            if on_scores is not None:
                on_scores(attempt, position, tuple(medians))
            guess[position] = best_byte
        if measure(bytes(guess)).accepted:
            if on_accept is not None:
                on_accept(attempt, 20, bytes(guess))
            return bytes(guess)
    raise ValueError("Timing recovery failed; increase samples or reduce noise")


def sleep_us(duration: int) -> None:
    time.sleep(duration / 1_000_000)
