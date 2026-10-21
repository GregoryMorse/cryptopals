"""Recover a secret cookie through stream- and block-length compression oracles."""

import zlib
from dataclasses import dataclass
from functools import cache
from hashlib import sha256

from Python.entropy import Entropy, SecureEntropy
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import aes128_cbc_encrypt, aes128_cbc_encrypt_manual
from Python.Set5.sha256_manual import digest as sha256_manual
from Python.Set7.lzss_manual import compress as lzss_compress

COOKIE = b"TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE="
ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="


def _decimal_manual(value: int) -> bytes:
    if value < 0:
        raise ValueError("Length must be nonnegative")
    if value == 0:
        return b"0"
    digits = bytearray()
    while value:
        digits.append(48 + value % 10)
        value //= 10
    digits.reverse()
    return bytes(digits)


class CompressionOracle:
    """Expose only encrypted length; encryption content cannot change length."""

    def __init__(
        self, secret: bytes = COOKIE, *, cbc: bool, manual: bool = False,
        full_encryption: bool = False, entropy: Entropy | None = None,
    ):
        self._secret, self._cbc, self._manual = bytes(secret), cbc, manual
        self._full_encryption = full_encryption
        self._entropy = entropy if entropy is not None else SecureEntropy()
        self.queries = 0

    def _request(self, payload: bytes) -> bytes:
        return (
            b"POST / HTTP/1.1\r\n"
            b"Host: hapless.com\r\n"
            b"Cookie: sessionid="
            + self._secret
            + b"\r\nContent-Length: "
            + (_decimal_manual(len(payload)) if self._manual
               else str(len(payload)).encode("ascii"))
            + b"\r\n\r\n"
            + payload
        )

    def _compress(self, payload: bytes) -> bytes:
        request = self._request(payload)
        return (
            lzss_compress(request) if self._manual
            else zlib.compress(request, level=9)
        )

    def encrypt_sample(self, payload: bytes, entropy: Entropy | None = None) -> bytes:
        """Construct real ciphertext to verify the length-only shortcut."""
        random = entropy if entropy is not None else SecureEntropy()
        compressed = self._compress(payload)
        if not self._cbc:
            pad = random.bytes(len(compressed))
            return bytes(
                left ^ right for left, right in zip(compressed, pad, strict=True)
            )
        key, iv = random.bytes(16), random.bytes(16)
        padded = (pkcs7_pad_manual if self._manual else pkcs7_pad)(compressed, 16)
        encrypt = aes128_cbc_encrypt_manual if self._manual else aes128_cbc_encrypt
        return encrypt(padded, key, iv)

    def length(self, payload: bytes) -> int:
        self.queries += 1
        if self._full_encryption:
            return len(self.encrypt_sample(payload, self._entropy))
        compressed = self._compress(payload)
        return len(pkcs7_pad(compressed, 16)) if self._cbc else len(compressed)


def _alignment_prefix(index: int) -> bytes:
    stream = b"".join(
        sha256(
            b"CBC alignment" + index.to_bytes(2, "big") + block.to_bytes(2, "big")
        ).digest()
        for block in range(4)
    )
    return stream[:index]


ALIGNMENTS = tuple(_alignment_prefix(index) for index in range(65))


def _alignment_prefix_manual(index: int) -> bytes:
    output = bytearray()
    for block in range(4):
        encoded = bytes((index >> 8, index & 255, block >> 8, block & 255))
        output.extend(sha256_manual(b"CBC alignment" + encoded))
    return bytes(output[:index])


ALIGNMENTS_MANUAL = tuple(_alignment_prefix_manual(index) for index in range(65))


def _candidate_score(oracle: CompressionOracle, candidate: bytes) -> tuple[int, ...]:
    token = b"sessionid=" + candidate
    # A sweep over distinct, incompressible prefixes turns a one-byte DEFLATE
    # improvement into one or more observable CBC block-boundary crossings.
    lengths = [oracle.length(prefix + token) for prefix in ALIGNMENTS]
    return (sum(lengths), max(lengths), *sorted(lengths))


def _candidate_score_manual(
    oracle: CompressionOracle, candidate: bytes
) -> tuple[int, ...]:
    token = b"sessionid=" + candidate
    ordered: list[int] = []
    total = 0
    maximum = 0
    for alignment in ALIGNMENTS_MANUAL:
        value = oracle.length(alignment + token)
        total += value
        if value > maximum:
            maximum = value
        position = len(ordered)
        while position and ordered[position - 1] > value:
            position -= 1
        ordered.insert(position, value)
    return (total, maximum, *ordered)


def recover_cookie_manual(
    oracle: CompressionOracle, *, length: int = len(COOKIE)
) -> bytes:
    if length < 1:
        raise ValueError("Cookie length must be positive")
    candidates = [b""]
    for _ in range(length):
        best: tuple[int, ...] | None = None
        winners: list[bytes] = []
        for prefix in candidates:
            for letter in ALPHABET:
                candidate = prefix + bytes((letter,))
                score = _candidate_score_manual(oracle, candidate)
                if best is None or score < best:
                    best = score
                    winners = [candidate]
                elif score == best and len(winners) < 8:
                    winners.append(candidate)
        candidates = winners
        if not candidates:
            raise RuntimeError("Compression oracle produced no candidate")
    if len(candidates) != 1:
        raise RuntimeError("Compression oracle left an unresolved candidate tie")
    return candidates[0]


def recover_cookie(oracle: CompressionOracle, *, length: int = len(COOKIE)) -> bytes:
    if length < 1:
        raise ValueError("Cookie length must be positive")
    candidates = [b""]
    for _ in range(length):
        scored = [
            (
                _candidate_score(oracle, prefix + bytes([letter])),
                prefix + bytes([letter]),
            )
            for prefix in candidates
            for letter in ALPHABET
        ]
        best = min(score for score, _ in scored)
        candidates = [candidate for score, candidate in scored if score == best][:8]
        if not candidates:
            raise RuntimeError("Compression oracle produced no candidate")
    # Every returned value is checked by the teaching fixture; a tie is an
    # explicit failure instead of an unverified heuristic answer.
    if len(candidates) != 1:
        raise RuntimeError("Compression oracle left an unresolved candidate tie")
    return candidates[0]


@dataclass(frozen=True)
class Recovery:
    stream: bytes
    cbc: bytes
    stream_queries: int
    cbc_queries: int


@cache
def solve() -> Recovery:
    stream_oracle = CompressionOracle(cbc=False)
    cbc_oracle = CompressionOracle(cbc=True)
    stream = recover_cookie(stream_oracle)
    cbc = recover_cookie(cbc_oracle)
    if stream != COOKIE or cbc != COOKIE:
        raise RuntimeError("Compression attack failed fixture verification")
    return Recovery(stream, cbc, stream_oracle.queries, cbc_oracle.queries)


@cache
def solve_manual() -> Recovery:
    stream_oracle = CompressionOracle(cbc=False, manual=True)
    cbc_oracle = CompressionOracle(cbc=True, manual=True)
    stream = recover_cookie_manual(stream_oracle)
    cbc = recover_cookie_manual(cbc_oracle)
    if stream != COOKIE or cbc != COOKIE:
        raise RuntimeError("Manual compression attack failed fixture verification")
    return Recovery(stream, cbc, stream_oracle.queries, cbc_oracle.queries)


def challenge51() -> bool:
    result = solve()
    manual = solve_manual()
    return (result.stream == result.cbc == manual.stream == manual.cbc == COOKIE
            and result.stream_queries == manual.stream_queries
            and result.cbc_queries == manual.cbc_queries)


def main() -> None:
    result = solve()
    print("Stream recovery: " + result.stream.decode("ascii"))
    print("CBC recovery: " + result.cbc.decode("ascii"))
    print(f"Queries: stream={result.stream_queries}, CBC={result.cbc_queries}")


if __name__ == "__main__":
    main()
