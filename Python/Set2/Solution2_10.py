"""Hand-written CBC chaining over the reviewed raw AES-128 ECB primitive."""

from hashlib import sha256
from pathlib import Path

from Python.data import DATA, read_base64
from Python.Set1.aes128_manual import decrypt_ecb as aes128_ecb_decrypt_manual
from Python.Set1.aes128_manual import encrypt_ecb as aes128_ecb_encrypt_manual
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set1.Solution1_2 import fixed_xor
from Python.Set1.Solution1_7 import (
    EXPECTED_RAW_SHA256,
    aes128_ecb_decrypt,
    aes128_ecb_encrypt,
)

KEY = b"YELLOW SUBMARINE"
IV = bytes(16)


def _validate(data: bytes, key: bytes, iv: bytes) -> None:
    if len(key) != 16 or len(iv) != 16 or len(data) % 16:
        raise ValueError("CBC requires a 16-byte key, 16-byte IV and complete blocks")


def aes128_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    _validate(plaintext, key, iv)
    output = bytearray()
    previous = iv
    for start in range(0, len(plaintext), 16):
        previous = aes128_ecb_encrypt(
            fixed_xor(plaintext[start : start + 16], previous), key
        )
        output.extend(previous)
    return bytes(output)


def aes128_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    _validate(ciphertext, key, iv)
    output = bytearray()
    previous = iv
    for start in range(0, len(ciphertext), 16):
        block = ciphertext[start : start + 16]
        output.extend(fixed_xor(aes128_ecb_decrypt(block, key), previous))
        previous = block
    return bytes(output)


def aes128_cbc_encrypt_manual(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    _validate(plaintext, key, iv)
    output = bytearray()
    previous = iv
    for start in range(0, len(plaintext), 16):
        previous = aes128_ecb_encrypt_manual(
            fixed_xor(plaintext[start : start + 16], previous), key
        )
        output.extend(previous)
    return bytes(output)


def aes128_cbc_decrypt_manual(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    _validate(ciphertext, key, iv)
    output = bytearray()
    previous = iv
    for start in range(0, len(ciphertext), 16):
        block = ciphertext[start : start + 16]
        output.extend(fixed_xor(aes128_ecb_decrypt_manual(block, key), previous))
        previous = block
    return bytes(output)


def solve(path: Path = DATA / "10.txt") -> bytes:
    return aes128_cbc_decrypt(read_base64(path), KEY, IV)


def solve_manual(path: Path = DATA / "10.txt") -> bytes:
    encoded = path.read_text(encoding="ascii").replace("\r", "").replace("\n", "")
    return aes128_cbc_decrypt_manual(decode_base64_manual(encoded), KEY, IV)


def challenge10() -> bool:
    plaintext = solve()
    manual = solve_manual()
    ciphertext = read_base64(DATA / "10.txt")
    return (
        sha256(plaintext).hexdigest() == EXPECTED_RAW_SHA256
        and aes128_cbc_encrypt(plaintext, KEY, IV) == ciphertext
        and manual == plaintext
        and aes128_cbc_encrypt_manual(manual, KEY, IV) == ciphertext
    )


def main() -> None:
    print(solve().decode("ascii"), end="")


if __name__ == "__main__":
    main()
