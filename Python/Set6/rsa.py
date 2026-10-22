"""Set 6 RSA fixtures and exact-width integer transformations."""

import json
from math import gcd
from dataclasses import dataclass
from functools import cache

from Python.data import DATA
from Python.entropy import Entropy
from Python.reliability import byte_rejection_attempts
from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set5.arithmetic import decode_integer_manual, extended_gcd, invmod, is_probable_prime, modexp
from Python.Set5.Solution5_39 import RsaPublicKey

FIXTURE_PRIMALITY_ROUNDS = 80


def verify_padding48_pratt(p: int, q: int, *, manual: bool = False) -> bool:
    """Check the complete Lucas certificates used by the 768-bit fixture."""
    certificate = json.loads((DATA / "pratt-padding48.json").read_text(encoding="utf-8"))
    if (int(certificate["roots"]["p"]), int(certificate["roots"]["q"])) != (p, q):
        return False
    certified: set[int] = set()
    power = modexp if manual else pow
    gcd_fn = (lambda left, right: extended_gcd(left, right)[0]) if manual else gcd
    for row in certificate["nodes"]:
        n, base = int(row["n"]), int(row["base"])
        factors = [int(factor) for factor in row["factors"]]
        product = 1
        for factor in factors:
            if factor not in certified:
                if factor >= 1_000_000 or factor < 2:
                    return False
                divisor = 2
                while divisor <= factor // divisor:
                    if factor % divisor == 0:
                        return False
                    divisor += 1
            product *= factor
        if n <= 2 or n in certified or product != n - 1 or power(base, n - 1, n) != 1:
            return False
        if any(gcd_fn(power(base, (n - 1) // factor, n) - 1, n) != 1 for factor in set(factors)):
            return False
        certified.add(n)
    return p in certified and q in certified


@dataclass(frozen=True)
class RsaKeyPair:
    public: RsaPublicKey
    private: int
    _p: int
    _q: int
    _q_inverse: int

    @classmethod
    def from_primes(
        cls, p: int, q: int, exponent: int = 3, *, manual: bool = False,
        certified_padding48: bool = False,
    ) -> "RsaKeyPair":
        if p <= 2 or q <= 2 or p == q or p % 2 == 0 or q % 2 == 0:
            raise ValueError("RSA factors must be distinct odd integers above two")
        if certified_padding48:
            if not verify_padding48_pratt(p, q, manual=manual):
                raise ValueError("RSA factor failed Lucas certificate validation")
        elif not is_probable_prime(p, rounds=FIXTURE_PRIMALITY_ROUNDS, manual=manual) or not is_probable_prime(
            q, rounds=FIXTURE_PRIMALITY_ROUNDS, manual=manual
        ):
            raise ValueError("RSA factor failed Miller–Rabin validation")
        phi = (p - 1) * (q - 1)
        return cls(
            RsaPublicKey(p * q, exponent), invmod(exponent, phi), p, q, invmod(q, p)
        )

    @property
    def width(self) -> int:
        return (self.public.modulus.bit_length() + 7) // 8

    def private_transform(self, value: int) -> int:
        if not 0 <= value < self.public.modulus:
            raise ValueError("RSA representative must be in 0..n-1")
        # CRT makes the many oracle calls practical. Python's native modular
        # power handles each half-size exponentiation; recombination is exact.
        left = pow(value, self.private % (self._p - 1), self._p)
        right = pow(value, self.private % (self._q - 1), self._q)
        return right + self._q * ((left - right) * self._q_inverse % self._p)

    def private_transform_manual(self, value: int) -> int:
        if not 0 <= value < self.public.modulus:
            raise ValueError("RSA representative must be in 0..n-1")
        left = modexp(value, self.private % (self._p - 1), self._p)
        right = modexp(value, self.private % (self._q - 1), self._q)
        return right + self._q * ((left - right) * self._q_inverse % self._p)

    def encode_block(self, value: int) -> bytes:
        if not 0 <= value < 1 << (8 * self.width):
            raise ValueError("Integer does not fit the RSA block width")
        return value.to_bytes(self.width, "big")

    def encode_block_manual(self, value: int) -> bytes:
        if not 0 <= value < 1 << (8 * self.width):
            raise ValueError("Integer does not fit the RSA block width")
        block = bytearray(self.width)
        for index in range(self.width - 1, -1, -1):
            block[index] = value & 0xFF
            value >>= 8
        return bytes(block)


@cache
def fixture_key(bits: int) -> RsaKeyPair:
    """Load public teaching factors, checking the 768-bit Lucas certificates."""
    fixture = json.loads((DATA / "rsa-set6-fixtures.json").read_text(encoding="utf-8"))[
        "keys"
    ]
    try:
        entry = fixture[str(bits)]
    except KeyError as error:
        raise ValueError("Unknown Set 6 RSA fixture size") from error
    key = RsaKeyPair.from_primes(int(entry["p_hex"], 16), int(entry["q_hex"], 16),
                                  certified_padding48=bits == 768)
    if key.public.modulus.bit_length() != bits:
        raise ValueError("Fixture modulus has the wrong bit length")
    return key


@cache
def fixture_key_manual(bits: int) -> RsaKeyPair:
    fixture = json.loads((DATA / "rsa-set6-fixtures.json").read_text(encoding="utf-8"))[
        "keys"
    ]
    try:
        entry = fixture[str(bits)]
    except KeyError as error:
        raise ValueError("Unknown Set 6 RSA fixture size") from error
    p = decode_integer_manual(decode_hex_manual(entry["p_hex"]))
    q = decode_integer_manual(decode_hex_manual(entry["q_hex"]))
    key = RsaKeyPair.from_primes(p, q, manual=True, certified_padding48=bits == 768)
    if key.public.modulus.bit_length() != bits:
        raise ValueError("Fixture modulus has the wrong bit length")
    return key


def nonzero_padding(count: int, entropy: Entropy) -> bytes:
    if count < 0:
        raise ValueError("Padding count must be nonnegative")
    attempts = byte_rejection_attempts(count)
    output = bytearray()
    for _ in range(count):
        for _ in range(attempts):
            value = entropy.bytes(1)[0]
            if value:
                output.append(value)
                break
        else:
            raise RuntimeError(
                "Nonzero padding sampling exceeded its reliability budget"
            )
    return bytes(output)


def pkcs1_v1_5_pad(message: bytes, width: int, entropy: Entropy) -> bytes:
    padding_length = width - len(message) - 3
    if padding_length < 8:
        raise ValueError("PKCS#1 v1.5 encryption needs at least eight padding bytes")
    return b"\x00\x02" + nonzero_padding(padding_length, entropy) + b"\x00" + message


def pkcs1_v1_5_unpad(block: bytes) -> bytes:
    if len(block) < 11 or block[:2] != b"\x00\x02":
        raise ValueError("Invalid PKCS#1 v1.5 encryption block")
    separator = block.find(b"\x00", 2)
    if separator < 10 or 0 in block[2:separator]:
        raise ValueError("Invalid PKCS#1 v1.5 padding string")
    return block[separator + 1 :]


def pkcs1_v1_5_unpad_manual(block: bytes) -> bytes:
    if len(block) < 11 or block[0] != 0 or block[1] != 2:
        raise ValueError("Invalid PKCS#1 v1.5 encryption block")
    separator = 2
    while separator < len(block) and block[separator] != 0:
        separator += 1
    if separator < 10 or separator == len(block):
        raise ValueError("Invalid PKCS#1 v1.5 padding string")
    return block[separator + 1:]


def ceil_div(numerator: int, denominator: int) -> int:
    if denominator <= 0:
        raise ValueError("Positive denominator required")
    return -(-numerator // denominator)
