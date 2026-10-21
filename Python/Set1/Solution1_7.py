"""AES-128 ECB with a maintained cipher library and an explicit raw-block contract."""

from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Python.data import DATA, read_base64
from Python.Set1.aes128_manual import decrypt_ecb as aes128_ecb_decrypt_manual
from Python.Set1.aes128_manual import encrypt_ecb as aes128_ecb_encrypt_manual
from Python.Set1.Solution1_1 import decode_base64_manual

KEY = b"YELLOW SUBMARINE"
EXPECTED_RAW_SHA256 = "368f2b80b437209451355b750181b378f425cc00af3922bcecc8d4a7d84a5198"


def aes128_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """Return raw plaintext, including any padding bytes already in the message."""
    if len(key) != 16 or len(ciphertext) % 16:
        raise ValueError(
            "AES-128 ECB requires a 16-byte key and complete 16-byte blocks"
        )
    decryptor = Cipher(algorithms.AES128(key), modes.ECB()).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def aes128_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    if len(key) != 16 or len(plaintext) % 16:
        raise ValueError(
            "AES-128 ECB requires a 16-byte key and complete 16-byte blocks"
        )
    encryptor = Cipher(algorithms.AES128(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def solve(path: Path = DATA / "7.txt") -> bytes:
    return aes128_ecb_decrypt(read_base64(path), KEY)


def solve_manual(path: Path = DATA / "7.txt") -> bytes:
    encoded = path.read_text(encoding="ascii").replace("\r", "").replace("\n", "")
    return aes128_ecb_decrypt_manual(decode_base64_manual(encoded), KEY)


def challenge7() -> bool:
    reference = solve()
    manual = solve_manual()
    return (
        sha256(reference).hexdigest() == EXPECTED_RAW_SHA256
        and manual == reference
        and aes128_ecb_encrypt_manual(manual, KEY) == read_base64(DATA / "7.txt")
    )


def main() -> None:
    plaintext = solve()
    if not challenge7():
        raise SystemExit("Challenge 7 failed")
    print(plaintext.decode("ascii"), end="")


if __name__ == "__main__":
    main()
