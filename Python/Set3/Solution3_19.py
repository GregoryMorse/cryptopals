"""Fixed-nonce CTR substitution: rank columns, then apply explicit checked cribs."""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from Python.data import DATA, read_base64_lines
from Python.entropy import SecureEntropy
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set1.Solution1_3 import byte_score
from Python.Set3.Solution3_18 import aes128_ctr, aes128_ctr_manual


class FixedNonceCtrService:
    def __init__(self, *, key: bytes | None = None, nonce: int = 0):
        self._key = SecureEntropy().bytes(16) if key is None else bytes(key)
        if len(self._key) != 16 or not 0 <= nonce < 2**64:
            raise ValueError("Use a 16-byte key and unsigned 64-bit nonce")
        self._nonce = nonce

    def encrypt_many(self, messages: Iterable[bytes]) -> tuple[bytes, ...]:
        return tuple(
            aes128_ctr(message, self._key, self._nonce) for message in messages
        )

    def encrypt_many_manual(self, messages: Iterable[bytes]) -> tuple[bytes, ...]:
        return tuple(
            aes128_ctr_manual(message, self._key, self._nonce) for message in messages
        )


@dataclass(frozen=True)
class ColumnGuess:
    position: int
    key: int
    samples: int
    margin: int


@dataclass(frozen=True)
class CtrRecovery:
    keystream: bytes
    plaintexts: tuple[bytes, ...]
    columns: tuple[ColumnGuess, ...]
    crib_positions: tuple[int, ...] = ()


def column_score(column: bytes, key: int, *, first: bool = False) -> int:
    score = sum(byte_score(value ^ key) for value in column)
    if first:
        # An explicit language prior: these records begin with sentence-like text.
        score += sum(
            100 if 65 <= value ^ key <= 90 else -100 if 97 <= value ^ key <= 122 else 0
            for value in column
        )
    return score


def column_score_manual(column: bytes, key: int, *, first: bool = False) -> int:
    score = 0
    for value in column:
        plaintext = value ^ key
        score += byte_score(plaintext)
        if first:
            if 65 <= plaintext <= 90:
                score += 100
            elif 97 <= plaintext <= 122:
                score -= 100
    return score


def estimate_columns(
    ciphertexts: tuple[bytes, ...], width: int
) -> tuple[ColumnGuess, ...]:
    if not ciphertexts or not 1 <= width <= max(map(len, ciphertexts)):
        raise ValueError("Supply ciphertexts and a nonempty observable width")
    answers = []
    for position in range(width):
        column = bytes(row[position] for row in ciphertexts if position < len(row))
        ranked = sorted(
            range(256),
            key=lambda key: (-column_score(column, key, first=position == 0), key),
        )
        winner, second = ranked[:2]
        margin = column_score(column, winner, first=position == 0) - column_score(
            column, second, first=position == 0
        )
        answers.append(ColumnGuess(position, winner, len(column), margin))
    return tuple(answers)


def estimate_columns_manual(
    ciphertexts: tuple[bytes, ...], width: int
) -> tuple[ColumnGuess, ...]:
    if not ciphertexts or not 1 <= width <= max(map(len, ciphertexts)):
        raise ValueError("Supply ciphertexts and a nonempty observable width")
    answers = []
    for position in range(width):
        column = bytes(row[position] for row in ciphertexts if position < len(row))
        best_key = second_key = -1
        best_score = second_score = 0
        for key in range(256):
            score = column_score_manual(column, key, first=position == 0)
            if best_key < 0 or score > best_score:
                second_key, second_score = best_key, best_score
                best_key, best_score = key, score
            elif second_key < 0 or score > second_score:
                second_key, second_score = key, score
        answers.append(
            ColumnGuess(position, best_key, len(column), best_score - second_score)
        )
    return tuple(answers)


def decrypt_rows(ciphertexts: tuple[bytes, ...], stream: bytes) -> tuple[bytes, ...]:
    return tuple(
        bytes(value ^ mask for value, mask in zip(row, stream, strict=False))
        for row in ciphertexts
    )


def decrypt_rows_manual(
    ciphertexts: tuple[bytes, ...], stream: bytes
) -> tuple[bytes, ...]:
    plaintexts = []
    for row in ciphertexts:
        plaintext = bytearray()
        for index in range(min(len(row), len(stream))):
            plaintext.append(row[index] ^ stream[index])
        plaintexts.append(bytes(plaintext))
    return tuple(plaintexts)


class SubstitutionAttacker:
    def __init__(self, ciphertexts: Iterable[bytes], *, manual: bool = False):
        self._ciphertexts = tuple(bytes(row) for row in ciphertexts)
        if not self._ciphertexts or not max(map(len, self._ciphertexts)):
            raise ValueError("Supply at least one nonempty ciphertext")
        self._known: dict[int, int] = {}
        self._manual = manual

    def add_crib(self, line: int, offset: int, plaintext: bytes) -> None:
        if not 0 <= line < len(self._ciphertexts):
            raise ValueError("Crib line is outside the intercepted messages")
        row = self._ciphertexts[line]
        if not plaintext or offset < 0 or offset + len(plaintext) > len(row):
            raise ValueError("Crib must fit within its intercepted ciphertext")
        inferred = {
            offset + index: row[offset + index] ^ value
            for index, value in enumerate(plaintext)
        }
        if any(
            position in self._known and self._known[position] != value
            for position, value in inferred.items()
        ):
            raise ValueError("Crib conflicts with an earlier plaintext assumption")
        self._known.update(inferred)

    def recover(self) -> CtrRecovery:
        estimate = estimate_columns_manual if self._manual else estimate_columns
        decrypt = decrypt_rows_manual if self._manual else decrypt_rows
        columns = estimate(self._ciphertexts, max(map(len, self._ciphertexts)))
        stream = bytes(self._known.get(guess.position, guess.key) for guess in columns)
        return CtrRecovery(
            stream,
            decrypt(self._ciphertexts, stream),
            columns,
            tuple(sorted(self._known)),
        )


# Only two records reach byte 34; resolve their ambiguous ending explicitly.
# This four-byte human language assumption is not a key or hidden plaintext lookup.
DEFAULT_CRIBS: tuple[tuple[int, int, bytes], ...] = ((37, 34, b"urn,"),)


def solve(path: Path = DATA / "19.txt") -> CtrRecovery:
    messages = read_base64_lines(path)
    service = FixedNonceCtrService(key=bytes(range(16)))
    attacker = SubstitutionAttacker(service.encrypt_many(messages))
    for line, offset, text in DEFAULT_CRIBS:
        attacker.add_crib(line, offset, text)
    return attacker.recover()


def read_base64_lines_manual(path: Path) -> tuple[bytes, ...]:
    return tuple(
        decode_base64_manual(line.strip())
        for line in path.read_text(encoding="ascii").splitlines()
    )


def solve_manual(path: Path = DATA / "19.txt") -> CtrRecovery:
    messages = read_base64_lines_manual(path)
    service = FixedNonceCtrService(key=bytes(range(16)))
    attacker = SubstitutionAttacker(service.encrypt_many_manual(messages), manual=True)
    for line, offset, text in DEFAULT_CRIBS:
        attacker.add_crib(line, offset, text)
    return attacker.recover()


def challenge19() -> bool:
    reference, manual = solve(), solve_manual()
    return reference == manual and manual.plaintexts == read_base64_lines(
        DATA / "19.txt"
    )


def main() -> None:
    result = solve()
    for plaintext in result.plaintexts:
        print(plaintext.decode("ascii"))
    print(f"Explicit crib positions: {len(result.crib_positions)}")


if __name__ == "__main__":
    main()
