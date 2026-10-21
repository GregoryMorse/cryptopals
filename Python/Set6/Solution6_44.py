"""Recover a DSA nonce and private key from two signatures sharing r."""

from dataclasses import dataclass
from hashlib import sha1

from Python.data import DATA
from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set4.hashes import sha1_digest_manual
from Python.Set5.arithmetic import decode_integer_manual, invmod, modexp
from Python.Set6.dsa import (
    DsaSignature,
    challenge_vectors,
    hex_integer_manual,
    recover_private_from_nonce,
    standard_parameters,
    standard_parameters_manual,
    verify_manual,
)
from Python.Set6.Solution6_43 import private_hex_manual


@dataclass(frozen=True)
class SignedRecord:
    message: bytes
    signature: DsaSignature
    message_hash: int


def load_records() -> tuple[SignedRecord, ...]:
    lines = (DATA / "44.txt").read_text(encoding="utf-8").splitlines()
    if len(lines) % 4:
        raise ValueError("Incomplete challenge 44 record")
    records = []
    for index in range(0, len(lines), 4):
        message_line, s_line, r_line, hash_line = lines[index : index + 4]
        if not (
            message_line.startswith("msg: ")
            and s_line.startswith("s: ")
            and r_line.startswith("r: ")
            and hash_line.startswith("m: ")
        ):
            raise ValueError("Malformed challenge 44 record")
        message = message_line[5:].encode("ascii")
        message_hash = int(hash_line[3:], 16)
        if int.from_bytes(sha1(message).digest(), "big") != message_hash:
            raise ValueError("Message hash mismatch; trailing spaces must be preserved")
        records.append(
            SignedRecord(
                message,
                DsaSignature(int(r_line[3:]), int(s_line[3:])),
                message_hash,
            )
        )
    return tuple(records)


def recover_repeated_nonce(
    records: tuple[SignedRecord, ...], public: int
) -> tuple[int, int, int, int]:
    parameters = standard_parameters()
    for first_index, first in enumerate(records):
        for second_index in range(first_index + 1, len(records)):
            second = records[second_index]
            if first.signature.r != second.signature.r:
                continue
            denominator = (first.signature.s - second.signature.s) % parameters.q
            if not denominator:
                continue
            nonce = (
                (first.message_hash - second.message_hash)
                * invmod(denominator, parameters.q)
                % parameters.q
            )
            private = recover_private_from_nonce(
                first.message_hash, first.signature, nonce, parameters.q
            )
            if modexp(parameters.g, private, parameters.p) == public:
                return private, nonce, first_index, second_index
    raise ValueError("No valid repeated-nonce pair found")


def decimal_integer_manual(digits: bytes) -> int:
    if not digits:
        raise ValueError("Empty decimal integer")
    value = 0
    for digit in digits:
        if not 48 <= digit <= 57:
            raise ValueError("Invalid decimal integer")
        value = 10 * value + digit - 48
    return value


def load_records_manual() -> tuple[SignedRecord, ...]:
    lines = (DATA / "44.txt").read_bytes().splitlines()
    if len(lines) % 4:
        raise ValueError("Incomplete challenge 44 record")
    records = []
    for index in range(0, len(lines), 4):
        message_line, s_line, r_line, hash_line = lines[index : index + 4]
        if not (message_line.startswith(b"msg: ") and s_line.startswith(b"s: ")
                and r_line.startswith(b"r: ") and hash_line.startswith(b"m: ")):
            raise ValueError("Malformed challenge 44 record")
        message = message_line[5:]
        message_hash = hex_integer_manual(hash_line[3:].decode("ascii"))
        if decode_integer_manual(sha1_digest_manual(message)) != message_hash:
            raise ValueError("Message hash mismatch; trailing spaces must be preserved")
        records.append(SignedRecord(
            message, DsaSignature(
                decimal_integer_manual(r_line[3:]),
                decimal_integer_manual(s_line[3:]),
            ), message_hash,
        ))
    return tuple(records)


def recover_repeated_nonce_manual(
    records: tuple[SignedRecord, ...], public: int
) -> tuple[int, int, int, int]:
    parameters = standard_parameters_manual()
    for first_index in range(len(records)):
        first = records[first_index]
        for second_index in range(first_index + 1, len(records)):
            second = records[second_index]
            if first.signature.r != second.signature.r:
                continue
            denominator = (first.signature.s - second.signature.s) % parameters.q
            if denominator == 0:
                continue
            nonce = ((first.message_hash - second.message_hash)
                     * invmod(denominator, parameters.q)) % parameters.q
            private = recover_private_from_nonce(
                first.message_hash, first.signature, nonce, parameters.q
            )
            if modexp(parameters.g, private, parameters.p) == public:
                return private, nonce, first_index, second_index
    raise ValueError("No valid repeated-nonce pair found")


def solve_manual() -> tuple[int, int, int, int]:
    vector = challenge_vectors()["challenge44"]
    public = hex_integer_manual(vector["y_hex"])
    records = load_records_manual()
    parameters = standard_parameters_manual()
    if not all(verify_manual(record.message, record.signature, parameters, public)
               for record in records):
        raise ValueError("Published DSA dataset contains an invalid signature")
    return recover_repeated_nonce_manual(records, public)


def solve() -> tuple[int, int, int, int]:
    vector = challenge_vectors()["challenge44"]
    return recover_repeated_nonce(load_records(), int(vector["y_hex"], 16))


def challenge44() -> bool:
    private, _, _, _ = solve()
    manual = solve_manual()
    expected = decode_hex_manual(challenge_vectors()["challenge44"]["fingerprint"])
    return (
        manual == solve()
        and sha1(f"{private:x}".encode("ascii")).digest() == expected
        and sha1_digest_manual(private_hex_manual(manual[0])) == expected
    )


def main() -> None:
    private, nonce, first, second = solve()
    print(f"Repeated DSA nonce: {nonce}")
    print(f"Colliding records: {first}, {second}")
    print(f"Recovered DSA private key: {private:x}")


if __name__ == "__main__":
    main()
