"""Recover an unpadded RSA plaintext through a replay-filtered decryption oracle."""

from collections.abc import Callable
from hashlib import sha256
from math import gcd

from Python.Set5.arithmetic import (
    decode_integer_manual,
    encode_integer,
    encode_integer_manual,
    extended_gcd,
    invmod,
    modexp,
)
from Python.Set5.sha256_manual import digest as sha256_manual
from Python.Set5.Solution5_39 import RsaPublicKey
from Python.Set6.rsa import RsaKeyPair, fixture_key, fixture_key_manual

MESSAGE = b'{"time":1356304276,"social":"555-55-5555"}'


class ReplayProtectedOracle:
    """Owns the private key and reveals each distinct ciphertext plaintext once."""

    def __init__(self, key: RsaKeyPair, *, manual: bool = False):
        self.public = key.public
        self._key, self._manual = key, manual
        self._seen: set[bytes] = set()
        self.queries = 0

    def decrypt_once(self, ciphertext: int) -> int:
        if not 0 <= ciphertext < self.public.modulus:
            raise ValueError("Ciphertext must be a canonical RSA representative")
        fingerprint = (
            sha256_manual(encode_integer_manual(ciphertext))
            if self._manual
            else sha256(encode_integer(ciphertext)).digest()
        )
        if fingerprint in self._seen:
            raise ValueError("Ciphertext replay rejected")
        self._seen.add(fingerprint)
        self.queries += 1
        return (
            self._key.private_transform_manual(ciphertext)
            if self._manual
            else self._key.private_transform(ciphertext)
        )


def recover_plaintext(
    public: RsaPublicKey,
    ciphertext: int,
    decrypt_once: Callable[[int], int],
    *,
    multiplier: int = 2,
    manual: bool = False,
) -> int:
    if not 0 <= ciphertext < public.modulus:
        raise ValueError("Ciphertext must be a canonical RSA representative")
    divisor = (extended_gcd(multiplier, public.modulus)[0] if manual
               else gcd(multiplier, public.modulus))
    if not 1 < multiplier < public.modulus or divisor != 1:
        raise ValueError("Multiplier must be a nontrivial unit modulo n")
    blinded = ciphertext * modexp(multiplier, public.exponent, public.modulus)
    blinded %= public.modulus
    if blinded == ciphertext:
        raise ValueError("Multiplier did not create a distinct ciphertext")
    transformed = decrypt_once(blinded)
    return transformed * invmod(multiplier, public.modulus) % public.modulus


def solve() -> bytes:
    key = fixture_key(1024)
    oracle = ReplayProtectedOracle(key)
    plaintext = int.from_bytes(MESSAGE, "big")
    ciphertext = key.public.encrypt_int(plaintext)
    # Simulate the intercepted ciphertext having already passed through the server.
    if oracle.decrypt_once(ciphertext) != plaintext:
        raise RuntimeError("RSA fixture failed its intercepted-message round trip")
    recovered = recover_plaintext(key.public, ciphertext, oracle.decrypt_once)
    return recovered.to_bytes(len(MESSAGE), "big")


def solve_manual() -> bytes:
    key = fixture_key_manual(1024)
    oracle = ReplayProtectedOracle(key, manual=True)
    plaintext = decode_integer_manual(MESSAGE)
    ciphertext = key.public.encrypt_int(plaintext)
    if oracle.decrypt_once(ciphertext) != plaintext:
        raise RuntimeError("RSA fixture failed its intercepted-message round trip")
    recovered = recover_plaintext(
        key.public, ciphertext, oracle.decrypt_once, manual=True
    )
    return key.encode_block_manual(recovered)[-len(MESSAGE):]


def challenge41() -> bool:
    return solve() == solve_manual() == MESSAGE


def main() -> None:
    print("Recovered unpadded message: " + solve().decode("ascii"))


if __name__ == "__main__":
    main()
