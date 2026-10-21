"""Recover an unpadded e=3 broadcast from public ciphertexts using CRT."""

from collections.abc import Sequence
from dataclasses import dataclass
from math import gcd, prod

from Python.Set5.arithmetic import (
    decode_integer_manual,
    extended_gcd,
    integer_root,
    invmod,
)
from Python.Set5.Solution5_39 import (
    RsaPublicKey,
    fixture_key,
    fixture_key_manual,
)

MESSAGE = b"Same plaintext, three RSA recipients."


@dataclass(frozen=True)
class Broadcast:
    public: RsaPublicKey
    ciphertext: int


def chinese_remainder(residues: Sequence[int], moduli: Sequence[int]) -> int:
    if not residues or len(residues) != len(moduli):
        raise ValueError("Supply equal nonempty residue and modulus collections")
    if any(modulus <= 1 for modulus in moduli):
        raise ValueError("Moduli must exceed one")
    for index, modulus in enumerate(moduli):
        if not 0 <= residues[index] < modulus:
            raise ValueError("Residues must be canonical")
        if any(gcd(modulus, earlier) != 1 for earlier in moduli[:index]):
            raise ValueError("CRT moduli must be pairwise coprime")
    total = prod(moduli)
    accumulated = sum(
        residue * (total // modulus) * invmod(total // modulus, modulus)
        for residue, modulus in zip(residues, moduli, strict=True)
    )
    # The official challenge's final instruction to omit this reduction is wrong.
    return accumulated % total


def chinese_remainder_manual(residues: Sequence[int], moduli: Sequence[int]) -> int:
    if not residues or len(residues) != len(moduli):
        raise ValueError("Supply equal nonempty residue and modulus collections")
    total = 1
    for index, modulus in enumerate(moduli):
        if modulus <= 1 or not 0 <= residues[index] < modulus:
            raise ValueError("Moduli must exceed one and residues must be canonical")
        for earlier in range(index):
            if extended_gcd(modulus, moduli[earlier])[0] != 1:
                raise ValueError("CRT moduli must be pairwise coprime")
        total *= modulus
    accumulated = 0
    for index, modulus in enumerate(moduli):
        partial = total // modulus
        accumulated += residues[index] * partial * invmod(partial, modulus)
    return accumulated % total


def recover_broadcast(records: Sequence[Broadcast]) -> int:
    if len(records) != 3 or any(record.public.exponent != 3 for record in records):
        raise ValueError("This broadcast attack needs three e=3 public ciphertexts")
    cube = chinese_remainder(
        [record.ciphertext for record in records],
        [record.public.modulus for record in records],
    )
    message = integer_root(cube, 3)
    if message**3 != cube or any(
        message >= record.public.modulus for record in records
    ):
        raise ValueError("CRT result is not an exact admissible cube")
    return message


def recover_broadcast_manual(records: Sequence[Broadcast]) -> int:
    if len(records) != 3:
        raise ValueError("This broadcast attack needs three e=3 public ciphertexts")
    residues: list[int] = []
    moduli: list[int] = []
    for record in records:
        if record.public.exponent != 3:
            raise ValueError("This broadcast attack needs three e=3 public ciphertexts")
        residues.append(record.ciphertext)
        moduli.append(record.public.modulus)
    cube = chinese_remainder_manual(residues, moduli)
    message = integer_root(cube, 3)
    if message * message * message != cube:
        raise ValueError("CRT result is not an exact cube")
    for modulus in moduli:
        if message >= modulus:
            raise ValueError("Recovered message exceeds a recipient modulus")
    return message


def fixture_broadcast(message: bytes = MESSAGE) -> tuple[Broadcast, ...]:
    value = int.from_bytes(message, "big")
    return tuple(
        Broadcast(
            fixture_key(index).public, fixture_key(index).public.encrypt_int(value)
        )
        for index in range(3)
    )


def solve() -> bytes:
    message = recover_broadcast(fixture_broadcast())
    return message.to_bytes(len(MESSAGE), "big")


def fixture_broadcast_manual(message: bytes = MESSAGE) -> tuple[Broadcast, ...]:
    value = decode_integer_manual(message)
    records = []
    for index in range(3):
        public = fixture_key_manual(index).public
        records.append(Broadcast(public, public.encrypt_int(value)))
    return tuple(records)


def solve_manual() -> bytes:
    message = recover_broadcast_manual(fixture_broadcast_manual())
    result = bytearray(len(MESSAGE))
    for index in range(len(result) - 1, -1, -1):
        result[index] = message & 0xFF
        message >>= 8
    if message:
        raise ValueError("Recovered integer exceeds the recorded byte length")
    return bytes(result)


def challenge40() -> bool:
    return solve() == solve_manual() == MESSAGE


def main() -> None:
    print("Recovered broadcast: " + solve().decode("ascii"))


if __name__ == "__main__":
    main()
