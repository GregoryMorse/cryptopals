"""Distinguish ECB and CBC with two distinct repeated-block probe regions."""

from collections.abc import Callable
from enum import StrEnum

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set1.aes128_manual import encrypt_ecb as aes128_ecb_encrypt_manual
from Python.Set1.Solution1_7 import aes128_ecb_encrypt
from Python.Set1.Solution1_8 import repeated_block_pairs
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import aes128_cbc_encrypt, aes128_cbc_encrypt_manual


class CipherMode(StrEnum):
    ECB = "ECB"
    CBC = "CBC"


PROBE = b"A" * 64 + b"B" * 64


class EncryptionOracle:
    """Fresh key, IV, affixes and hidden mode on each request."""

    def __init__(self, entropy: Entropy | None = None):
        self._entropy = entropy if entropy is not None else SecureEntropy()

    def encrypt(self, data: bytes) -> bytes:
        key = self._entropy.bytes(16)
        prefix = self._entropy.bytes(5 + self._entropy.below(6))
        suffix = self._entropy.bytes(5 + self._entropy.below(6))
        plaintext = pkcs7_pad(prefix + data + suffix)
        if self._entropy.below(2) == 0:
            return aes128_ecb_encrypt(plaintext, key)
        return aes128_cbc_encrypt(plaintext, key, self._entropy.bytes(16))

    def encrypt_manual(self, data: bytes) -> bytes:
        key = self._entropy.bytes(16)
        prefix = self._entropy.bytes(5 + self._entropy.below(6))
        suffix = self._entropy.bytes(5 + self._entropy.below(6))
        plaintext = pkcs7_pad_manual(prefix + data + suffix)
        if self._entropy.below(2) == 0:
            return aes128_ecb_encrypt_manual(plaintext, key)
        return aes128_cbc_encrypt_manual(plaintext, key, self._entropy.bytes(16))


def classify_mode(ciphertext: bytes) -> CipherMode:
    if len(ciphertext) < 8 * 16 or len(ciphertext) % 16:
        raise ValueError("Expected complete ciphertext with both probe regions")
    first = ciphertext[16:64]
    second = ciphertext[5 * 16 : 8 * 16]
    boundary = ciphertext[4 * 16 : 5 * 16]
    return (
        CipherMode.ECB
        if repeated_block_pairs(first) == 3
        and repeated_block_pairs(second) == 3
        and boundary != second[:16]
        else CipherMode.CBC
    )


def classify_mode_manual(ciphertext: bytes) -> CipherMode:
    if len(ciphertext) < 8 * 16 or len(ciphertext) % 16:
        raise ValueError("Expected complete ciphertext with both probe regions")
    a = ciphertext[16:32]
    b = ciphertext[5 * 16 : 6 * 16]
    boundary = ciphertext[4 * 16 : 5 * 16]
    return (
        CipherMode.ECB
        if a == ciphertext[32:48] == ciphertext[48:64]
        and b == ciphertext[6 * 16 : 7 * 16] == ciphertext[7 * 16 : 8 * 16]
        and boundary != b
        else CipherMode.CBC
    )


def detect_mode(encrypt: Callable[[bytes], bytes]) -> CipherMode:
    return classify_mode(encrypt(PROBE))


def detect_mode_manual(encrypt: Callable[[bytes], bytes]) -> CipherMode:
    return classify_mode_manual(encrypt(PROBE))


def challenge11() -> bool:
    for expected in CipherMode:
        mode = 0 if expected is CipherMode.ECB else 1
        oracle = EncryptionOracle(FixtureEntropy(mode=mode))
        manual = EncryptionOracle(FixtureEntropy(mode=mode))
        if (
            detect_mode(oracle.encrypt) is not expected
            or detect_mode_manual(manual.encrypt_manual) is not expected
        ):
            return False
    return True


def main() -> None:
    for mode in CipherMode:
        oracle = EncryptionOracle(
            FixtureEntropy(mode=0 if mode is CipherMode.ECB else 1)
        )
        print(f"{mode}: {detect_mode(oracle.encrypt)}")


if __name__ == "__main__":
    main()
