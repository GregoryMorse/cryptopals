"""Truncate fixed-nonce CTR records, transpose, and score all 256 column masks."""

from pathlib import Path

from Python.data import DATA, read_base64_lines
from Python.Set3.Solution3_19 import (
    CtrRecovery,
    FixedNonceCtrService,
    decrypt_rows,
    decrypt_rows_manual,
    estimate_columns,
    estimate_columns_manual,
    read_base64_lines_manual,
)


def recover_common(ciphertexts: tuple[bytes, ...]) -> CtrRecovery:
    if not ciphertexts or not min(map(len, ciphertexts)):
        raise ValueError("Every ciphertext must contribute a nonempty common prefix")
    width = min(map(len, ciphertexts))
    # This is repeating-key XOR with known key length; no size inference is needed.
    columns = estimate_columns(ciphertexts, width)
    stream = bytes(guess.key for guess in columns)
    return CtrRecovery(stream, decrypt_rows(ciphertexts, stream), columns)


def recover_common_manual(ciphertexts: tuple[bytes, ...]) -> CtrRecovery:
    if not ciphertexts or not min(map(len, ciphertexts)):
        raise ValueError("Every ciphertext must contribute a nonempty common prefix")
    width = min(map(len, ciphertexts))
    columns = estimate_columns_manual(ciphertexts, width)
    stream = bytes(guess.key for guess in columns)
    return CtrRecovery(stream, decrypt_rows_manual(ciphertexts, stream), columns)


def solve(path: Path = DATA / "20.txt") -> CtrRecovery:
    service = FixedNonceCtrService(key=bytes(range(16)))
    return recover_common(service.encrypt_many(read_base64_lines(path)))


def solve_manual(path: Path = DATA / "20.txt") -> CtrRecovery:
    service = FixedNonceCtrService(key=bytes(range(16)))
    return recover_common_manual(
        service.encrypt_many_manual(read_base64_lines_manual(path))
    )


def challenge20() -> bool:
    messages = read_base64_lines(DATA / "20.txt")
    width = min(map(len, messages))
    reference, manual = solve(), solve_manual()
    return reference == manual and manual.plaintexts == tuple(
        row[:width] for row in messages
    )


def main() -> None:
    result = solve()
    for plaintext in result.plaintexts:
        print(plaintext.decode("ascii"))
    print(f"Recovered common prefix: {len(result.keystream)} bytes per record")


if __name__ == "__main__":
    main()
