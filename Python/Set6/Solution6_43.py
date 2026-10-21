"""Recover a DSA private key by exhaustively checking a 16-bit nonce."""

from functools import cache
from hashlib import sha1

from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set4.hashes import sha1_digest_manual
from Python.Set5.arithmetic import modexp
from Python.Set6.dsa import (
    DsaSignature,
    challenge_vectors,
    hash_integer,
    hash_integer_manual,
    hex_integer_manual,
    recover_private_from_nonce,
    standard_parameters,
    standard_parameters_manual,
    verify,
    verify_manual,
)


def recover_small_nonce(
    message: bytes, signature: DsaSignature, public: int, *, limit: int = (1 << 16) - 1
) -> tuple[int, int]:
    parameters = standard_parameters()
    message_hash = hash_integer(message)
    power = 1
    for nonce in range(1, limit + 1):
        # Enumerate consecutive powers with one multiplication per candidate.
        power = power * parameters.g % parameters.p
        if power % parameters.q != signature.r:
            continue
        private = recover_private_from_nonce(
            message_hash, signature, nonce, parameters.q
        )
        if modexp(parameters.g, private, parameters.p) == public:
            return private, nonce
    raise ValueError("No nonce in the supplied range matches the public transcript")


@cache
def solve() -> tuple[int, int]:
    vector = challenge_vectors()["challenge43"]
    message = vector["message"].encode("ascii")
    if sha1(message).hexdigest() != vector["sha1"]:
        raise ValueError("Published DSA message does not match its SHA-1 digest")
    signature = DsaSignature(vector["r"], vector["s"])
    public = int(vector["y_hex"], 16)
    if not verify(message, signature, standard_parameters(), public):
        raise ValueError("Published DSA transcript does not verify")
    return recover_small_nonce(message, signature, public)


def recover_small_nonce_manual(
    message: bytes, signature: DsaSignature, public: int, *, limit: int = (1 << 16) - 1
) -> tuple[int, int]:
    parameters = standard_parameters_manual()
    message_hash = hash_integer_manual(message)
    power = 1
    for nonce in range(1, limit + 1):
        power = power * parameters.g % parameters.p
        if power % parameters.q != signature.r:
            continue
        private = recover_private_from_nonce(
            message_hash, signature, nonce, parameters.q
        )
        if modexp(parameters.g, private, parameters.p) == public:
            return private, nonce
    raise ValueError("No nonce in the supplied range matches the public transcript")


def private_hex_manual(value: int) -> bytes:
    if value < 0:
        raise ValueError("Private key must be nonnegative")
    digits = b"0123456789abcdef"
    if value == 0:
        return b"0"
    result = bytearray()
    while value:
        result.append(digits[value & 15])
        value >>= 4
    result.reverse()
    return bytes(result)


@cache
def solve_manual() -> tuple[int, int]:
    vector = challenge_vectors()["challenge43"]
    message = vector["message"].encode("ascii")
    if sha1_digest_manual(message) != decode_hex_manual(vector["sha1"]):
        raise ValueError("Published DSA message does not match its SHA-1 digest")
    signature = DsaSignature(vector["r"], vector["s"])
    public = hex_integer_manual(vector["y_hex"])
    if not verify_manual(message, signature, standard_parameters_manual(), public):
        raise ValueError("Published DSA transcript does not verify")
    return recover_small_nonce_manual(message, signature, public)


def challenge43() -> bool:
    private, nonce = solve()
    manual_private, manual_nonce = solve_manual()
    fingerprint = sha1(f"{private:x}".encode("ascii")).hexdigest()
    manual_fingerprint = sha1_digest_manual(private_hex_manual(manual_private))
    return (
        (private, nonce) == (manual_private, manual_nonce)
        and manual_fingerprint == decode_hex_manual(
            challenge_vectors()["challenge43"]["fingerprint"]
        )
        and nonce == 16575
        and fingerprint == challenge_vectors()["challenge43"]["fingerprint"]
    )


def main() -> None:
    private, nonce = solve()
    print(f"Recovered DSA nonce: {nonce}")
    print(f"Recovered DSA private key: {private:x}")


if __name__ == "__main__":
    main()
