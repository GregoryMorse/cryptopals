"""Textbook RSA: explicit EGCD/inverse, prime generation and unsigned encoding."""

import json
from dataclasses import dataclass
from functools import cache
from math import gcd

from Python.data import DATA
from Python.entropy import Entropy, SecureEntropy
from Python.reliability import OPERATION_RETRY_LIMIT
from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set5.arithmetic import (
    decode_integer_manual,
    extended_gcd,
    generate_prime,
    invmod,
    is_probable_prime,
    modexp,
)
from Python.Set5.pari_gp import is_prime_proven

MESSAGE = b"Cryptopals: textbook RSA"


@dataclass(frozen=True)
class RsaCiphertext:
    length: int
    value: int


@dataclass(frozen=True)
class RsaPublicKey:
    modulus: int
    exponent: int = 3

    def __post_init__(self) -> None:
        if self.modulus <= 1 or self.exponent < 3 or self.exponent % 2 == 0:
            raise ValueError("Invalid RSA public key")

    def encrypt_int(self, message: int) -> int:
        if not 0 <= message < self.modulus:
            raise ValueError("Plaintext integer must be in 0..n-1")
        return modexp(message, self.exponent, self.modulus)

    def encrypt_bytes(self, message: bytes) -> RsaCiphertext:
        if len(message) > (self.modulus.bit_length() + 7) // 8:
            raise ValueError("Message is longer than the modulus byte width")
        return RsaCiphertext(
            len(message), self.encrypt_int(int.from_bytes(message, "big"))
        )

    def encrypt_bytes_manual(self, message: bytes) -> RsaCiphertext:
        if len(message) > (self.modulus.bit_length() + 7) // 8:
            raise ValueError("Message is longer than the modulus byte width")
        return RsaCiphertext(
            len(message), self.encrypt_int(decode_integer_manual(message))
        )


class RsaPrivateKey:
    def __init__(self, modulus: int, exponent: int, private: int):
        if modulus <= 1 or private <= 0:
            raise ValueError("Invalid RSA private parameters")
        self.public, self._private = RsaPublicKey(modulus, exponent), private

    @classmethod
    def from_primes(
        cls, p: int, q: int, *, exponent: int = 3, entropy: Entropy | None = None,
        manual: bool = False, prove_with_pari_gp: bool = False,
        gp_executable: str = "gp",
    ) -> "RsaPrivateKey":
        source = entropy or SecureEntropy()

        def prime_check(value: int) -> bool:
            if prove_with_pari_gp:
                return is_prime_proven(value, executable=gp_executable)
            return is_probable_prime(value, entropy=source, manual=manual)

        if (
            p == q
            or not prime_check(p)
            or not prime_check(q)
        ):
            raise ValueError("RSA requires distinct accepted prime factors")
        totient = (p - 1) * (q - 1)
        divisor = (extended_gcd(exponent, totient)[0] if manual
                   else gcd(exponent, totient))
        if exponent < 3 or exponent % 2 == 0 or divisor != 1:
            raise ValueError("Public exponent must be odd and coprime to the totient")
        return cls(p * q, exponent, invmod(exponent, totient))

    @classmethod
    def generate(
        cls, *, bits: int = 2048, exponent: int = 3, entropy: Entropy | None = None,
        manual: bool = False,
    ) -> "RsaPrivateKey":
        if bits < 64 or exponent < 3 or exponent % 2 == 0:
            raise ValueError("Use at least 64 modulus bits and an odd exponent")
        source = entropy or SecureEntropy()
        for _ in range(OPERATION_RETRY_LIMIT):
            p = generate_prime(
                bits // 2, exponent=exponent, entropy=source, manual=manual
            )
            q = generate_prime(
                bits - bits // 2, exponent=exponent, entropy=source, manual=manual
            )
            if p != q and (p * q).bit_length() == bits:
                return cls.from_primes(
                    p, q, exponent=exponent, entropy=source, manual=manual
                )
        raise RuntimeError("RSA generation exceeded its key-pair retry budget")

    def decrypt_int(self, ciphertext: int) -> int:
        if not 0 <= ciphertext < self.public.modulus:
            raise ValueError("Ciphertext integer must be in 0..n-1")
        return modexp(ciphertext, self._private, self.public.modulus)

    def decrypt_bytes(self, ciphertext: RsaCiphertext) -> bytes:
        if not 0 <= ciphertext.length <= (self.public.modulus.bit_length() + 7) // 8:
            raise ValueError("Invalid recorded byte length")
        plaintext = self.decrypt_int(ciphertext.value)
        if plaintext >= 1 << (8 * ciphertext.length):
            raise ValueError("Plaintext does not fit the recorded byte length")
        return plaintext.to_bytes(ciphertext.length, "big")

    def decrypt_bytes_manual(self, ciphertext: RsaCiphertext) -> bytes:
        width = (self.public.modulus.bit_length() + 7) // 8
        if not 0 <= ciphertext.length <= width:
            raise ValueError("Invalid recorded byte length")
        plaintext = self.decrypt_int(ciphertext.value)
        if plaintext >= 1 << (8 * ciphertext.length):
            raise ValueError("Plaintext does not fit the recorded byte length")
        digits = bytearray(ciphertext.length)
        for index in range(ciphertext.length - 1, -1, -1):
            digits[index] = plaintext & 0xFF
            plaintext >>= 8
        return bytes(digits)


@cache
def fixture_key(index: int = 0) -> RsaPrivateKey:
    """Public 512-bit teaching fixtures, generated independently with OpenSSL."""
    keys = json.loads((DATA / "rsa-set5-fixtures.json").read_text(encoding="utf-8"))[
        "keys"
    ]
    if not 0 <= index < len(keys):
        raise ValueError("Unknown RSA fixture")
    key = keys[index]
    return RsaPrivateKey.from_primes(int(key["p_hex"], 16), int(key["q_hex"], 16))


@cache
def fixture_key_manual(index: int = 0) -> RsaPrivateKey:
    keys = json.loads((DATA / "rsa-set5-fixtures.json").read_text(encoding="utf-8"))[
        "keys"
    ]
    if not 0 <= index < len(keys):
        raise ValueError("Unknown RSA fixture")
    key = keys[index]
    p = decode_integer_manual(decode_hex_manual(key["p_hex"]))
    q = decode_integer_manual(decode_hex_manual(key["q_hex"]))
    return RsaPrivateKey.from_primes(p, q, manual=True)


def solve() -> tuple[int, bytes]:
    key = fixture_key()
    integer = key.decrypt_int(key.public.encrypt_int(42))
    message = key.decrypt_bytes(key.public.encrypt_bytes(MESSAGE))
    return integer, message


def solve_manual() -> tuple[int, bytes]:
    key = fixture_key_manual()
    integer = key.decrypt_int(key.public.encrypt_int(42))
    message = key.decrypt_bytes_manual(key.public.encrypt_bytes_manual(MESSAGE))
    return integer, message


def challenge39() -> bool:
    return invmod(17, 3120) == 2753 and solve() == solve_manual() == (42, MESSAGE)


def main() -> None:
    integer, message = solve()
    print(f"RSA integer round trip: {integer}")
    print("RSA byte round trip: " + message.decode("ascii"))


if __name__ == "__main__":
    main()
