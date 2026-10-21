"""Recover a PKCS#1 v1.5 plaintext with Bleichenbacher's simple-case attack."""

from functools import cache

from Python.entropy import FixtureEntropy
from Python.Set5.arithmetic import decode_integer_manual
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

MESSAGE = b"kick it, CC"


@cache
def solve() -> tuple[bytes, int, int]:
    key = fixture_key(256)
    block = pkcs1_v1_5_pad(MESSAGE, key.width, FixtureEntropy(b"Challenge 47"))
    ciphertext = key.public.encrypt_int(int.from_bytes(block, "big"))
    oracle = Pkcs1PrefixOracle(key)
    result = recover_plaintext(
        key.public, ciphertext, oracle.is_conforming, assume_conforming=True
    )
    if result.queries != oracle.queries:
        raise ValueError("Query accounting mismatch")
    recovered = key.encode_block(result.plaintext)
    return pkcs1_v1_5_unpad(recovered), result.queries, result.maximum_intervals


@cache
def solve_manual() -> tuple[bytes, int, int]:
    key = fixture_key_manual(256)
    block = pkcs1_v1_5_pad(MESSAGE, key.width, FixtureEntropy(b"Challenge 47"))
    ciphertext = key.public.encrypt_int(decode_integer_manual(block))
    oracle = Pkcs1PrefixOracle(key, manual=True)
    result = recover_plaintext_manual(
        key.public, ciphertext, oracle.is_conforming, assume_conforming=True
    )
    if result.queries != oracle.queries:
        raise ValueError("Query accounting mismatch")
    recovered = key.encode_block_manual(result.plaintext)
    return (pkcs1_v1_5_unpad_manual(recovered), result.queries,
            result.maximum_intervals)


def challenge47() -> bool:
    recovered, queries, _ = solve()
    return solve() == solve_manual() and recovered == MESSAGE and queries > 0


def main() -> None:
    recovered, queries, intervals = solve()
    print("Bleichenbacher plaintext: " + recovered.decode("ascii"))
    print(f"Oracle queries: {queries}; maximum simultaneous intervals: {intervals}")


if __name__ == "__main__":
    main()
