"""Recover a textbook RSA plaintext using only a one-bit parity oracle."""

from base64 import b64decode
from collections.abc import Callable

from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set5.arithmetic import decode_integer_manual, modexp
from Python.Set5.Solution5_39 import RsaPublicKey
from Python.Set6.rsa import RsaKeyPair, fixture_key, fixture_key_manual

ENCODED = (
    "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBG"
    "dW5reSBDb2xkIE1lZGluYQ=="
)


class ParityOracle:
    def __init__(self, key: RsaKeyPair, *, manual: bool = False):
        self.public = key.public
        self._key = key
        self.queries = 0
        self._manual = manual

    def is_even(self, ciphertext: int) -> bool:
        if not 0 <= ciphertext < self.public.modulus:
            raise ValueError("Ciphertext must be a canonical RSA representative")
        self.queries += 1
        decrypted = (self._key.private_transform_manual(ciphertext) if self._manual
                     else self._key.private_transform(ciphertext))
        return decrypted % 2 == 0


def recover_plaintext(
    public: RsaPublicKey, ciphertext: int, is_even: Callable[[int], bool], *,
    manual: bool = False,
) -> tuple[int, int]:
    if public.modulus % 2 == 0:
        raise ValueError("The parity interval argument requires an odd modulus")
    if not 0 <= ciphertext < public.modulus:
        raise ValueError("Ciphertext must be a canonical RSA representative")
    lower, upper, denominator = 0, public.modulus, 1
    multiplier = modexp(2, public.exponent, public.modulus)
    chosen = ciphertext
    query_count = public.modulus.bit_length() + 1
    if manual:
        bits, remaining = 0, public.modulus
        while remaining:
            bits += 1
            remaining >>= 1
        query_count = bits + 1
    for _ in range(query_count):
        chosen = chosen * multiplier % public.modulus
        old_lower, old_upper = lower, upper
        denominator *= 2
        if is_even(chosen):
            lower, upper = 2 * old_lower, old_lower + old_upper
        else:
            lower, upper = old_lower + old_upper, 2 * old_upper
    first = -(-lower // denominator)
    last = upper // denominator
    for candidate in range(max(0, first - 1), min(public.modulus - 1, last + 1) + 1):
        if public.encrypt_int(candidate) == ciphertext:
            return candidate, query_count
    raise ValueError("Parity intervals did not isolate the plaintext")


def recover_plaintext_manual(
    public: RsaPublicKey, ciphertext: int, is_even: Callable[[int], bool]
) -> tuple[int, int]:
    return recover_plaintext(public, ciphertext, is_even, manual=True)


def solve() -> bytes:
    key = fixture_key(1024)
    oracle = ParityOracle(key)
    message = b64decode(ENCODED, validate=True)
    ciphertext = key.public.encrypt_int(int.from_bytes(message, "big"))
    recovered, queries = recover_plaintext(key.public, ciphertext, oracle.is_even)
    if queries != oracle.queries:
        raise ValueError("Query accounting mismatch")
    return recovered.to_bytes(len(message), "big")


def solve_manual() -> bytes:
    key = fixture_key_manual(1024)
    oracle = ParityOracle(key, manual=True)
    message = decode_base64_manual(ENCODED)
    ciphertext = key.public.encrypt_int(decode_integer_manual(message))
    recovered, queries = recover_plaintext_manual(
        key.public, ciphertext, oracle.is_even
    )
    if queries != oracle.queries:
        raise ValueError("Query accounting mismatch")
    return key.encode_block_manual(recovered)[-len(message):]


def challenge46() -> bool:
    return solve() == solve_manual() == b64decode(ENCODED, validate=True)


def main() -> None:
    print("Parity-oracle plaintext: " + solve().decode("ascii"))


if __name__ == "__main__":
    main()
