"""Run the complete Bleichenbacher attack with blinding and interval unions."""

from functools import cache

from Python.entropy import FixtureEntropy
from Python.Set5.arithmetic import decode_integer_manual, invmod
from Python.Set6.bleichenbacher import (
    Pkcs1PrefixOracle,
    recover_plaintext,
    recover_plaintext_manual,
)
from Python.Set6.rsa import (
    fixture_key,
    fixture_key_manual,
    pkcs1_v1_5_pad,
    pkcs1_v1_5_unpad,
    pkcs1_v1_5_unpad_manual,
)

MESSAGE = b"Complete interval recovery keeps every surviving range."


@cache
def solve() -> tuple[bytes, int, int, int]:
    key = fixture_key(768)
    block = pkcs1_v1_5_pad(MESSAGE, key.width, FixtureEntropy(b"Challenge 48/certified/2"))
    conforming = int.from_bytes(block, "big")
    # Start from a deliberately nonconforming encryption. Step 1 must blind it
    # into the PKCS interval before the standard interval search can begin.
    plaintext = conforming * invmod(3, key.public.modulus) % key.public.modulus
    ciphertext = key.public.encrypt_int(plaintext)
    oracle = Pkcs1PrefixOracle(key)
    result = recover_plaintext(
        key.public, ciphertext, oracle.is_conforming, assume_conforming=False
    )
    if result.queries != oracle.queries:
        raise ValueError("Query accounting mismatch")
    recovered_block = key.encode_block(result.plaintext * 3 % key.public.modulus)
    return (
        pkcs1_v1_5_unpad(recovered_block),
        result.queries,
        result.maximum_intervals,
        result.blinding_factor,
    )


@cache
def solve_manual() -> tuple[bytes, int, int, int]:
    key = fixture_key_manual(768)
    block = pkcs1_v1_5_pad(MESSAGE, key.width, FixtureEntropy(b"Challenge 48/certified/2"))
    conforming = decode_integer_manual(block)
    plaintext = conforming * invmod(3, key.public.modulus) % key.public.modulus
    ciphertext = key.public.encrypt_int(plaintext)
    oracle = Pkcs1PrefixOracle(key, manual=True)
    result = recover_plaintext_manual(
        key.public, ciphertext, oracle.is_conforming, assume_conforming=False
    )
    if result.queries != oracle.queries:
        raise ValueError("Query accounting mismatch")
    recovered_block = key.encode_block_manual(result.plaintext * 3 % key.public.modulus)
    return (
        pkcs1_v1_5_unpad_manual(recovered_block),
        result.queries,
        result.maximum_intervals,
        result.blinding_factor,
    )

def challenge48() -> bool:
    recovered, queries, intervals, blinding = solve()
    return (
        solve() == solve_manual()
        and recovered == MESSAGE
        and queries > 0
        and intervals > 1
        and blinding > 1
    )


def main() -> None:
    recovered, queries, intervals, blinding = solve()
    print("Complete Bleichenbacher plaintext: " + recovered.decode("ascii"))
    print(
        f"Oracle queries: {queries}; maximum intervals: {intervals}; "
        f"initial blinding factor: {blinding}"
    )


if __name__ == "__main__":
    main()
