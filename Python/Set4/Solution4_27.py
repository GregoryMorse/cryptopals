"""Recover a CBC key reused as IV from the receiver's plaintext error."""

from collections.abc import Callable

from Python.entropy import Entropy, SecureEntropy
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import (
    aes128_cbc_decrypt,
    aes128_cbc_decrypt_manual,
    aes128_cbc_encrypt,
    aes128_cbc_encrypt_manual,
)
from Python.Set2.Solution2_15 import pkcs7_unpad, pkcs7_unpad_manual


class PlaintextLeakError(ValueError):
    def __init__(self, plaintext: bytes):
        super().__init__("Receiver rejected non-ASCII plaintext")
        self.plaintext = bytes(plaintext)


class IvEqualsKeyService:
    def __init__(self, *, key: bytes | None = None, entropy: Entropy | None = None):
        self._key = (
            bytes(key) if key is not None else (entropy or SecureEntropy()).bytes(16)
        )
        if len(self._key) != 16:
            raise ValueError("Use a 16-byte AES key")

    def encrypt(self, plaintext: bytes) -> bytes:
        if any(byte >= 128 for byte in plaintext):
            raise ValueError("Sender accepts ASCII bytes only")
        return aes128_cbc_encrypt(pkcs7_pad(plaintext), self._key, self._key)

    def encrypt_manual(self, plaintext: bytes) -> bytes:
        for value in plaintext:
            if value >= 128:
                raise ValueError("Sender accepts ASCII bytes only")
        padded = pkcs7_pad_manual(plaintext)
        return aes128_cbc_encrypt_manual(padded, self._key, self._key)

    def validate_manual(self, ciphertext: bytes) -> bool:
        plaintext = pkcs7_unpad_manual(
            aes128_cbc_decrypt_manual(ciphertext, self._key, self._key)
        )
        for value in plaintext:
            if value >= 128:
                raise PlaintextLeakError(plaintext)
        return True

    def validate(self, ciphertext: bytes) -> bool:
        plaintext = pkcs7_unpad(aes128_cbc_decrypt(ciphertext, self._key, self._key))
        if any(byte >= 128 for byte in plaintext):
            raise PlaintextLeakError(plaintext)
        return True


def recover_key(
    encrypt: Callable[[bytes], bytes], validate: Callable[[bytes], bool]
) -> bytes:
    captured = encrypt(b"A" * 64)
    if len(captured) < 80 or len(captured) % 16:
        raise ValueError("Need at least five complete CBC blocks")
    first = captured[:16]
    # Retain the final pair: final padding stays valid even when checked first.
    for delta in (bytes(16), bytes([128]) * 16):
        forged = first + delta + first + captured[-32:]
        try:
            validate(forged)
        except PlaintextLeakError as leak:
            if len(leak.plaintext) < 48:
                raise ValueError("Receiver leaked fewer than three blocks") from leak
            return bytes(
                a ^ b ^ mask
                for a, b, mask in zip(
                    leak.plaintext[:16], leak.plaintext[32:48], delta, strict=True
                )
            )
    raise ValueError("Receiver did not provide the required plaintext error")


def recover_key_manual(
    encrypt: Callable[[bytes], bytes], validate: Callable[[bytes], bool]
) -> bytes:
    captured = encrypt(bytes([ord("A")] * 64))
    if len(captured) < 80 or len(captured) % 16:
        raise ValueError("Need at least five complete CBC blocks")
    first = captured[:16]
    for delta in (bytes(16), bytes([128] * 16)):
        forged = first + delta + first + captured[-32:]
        try:
            validate(forged)
        except PlaintextLeakError as leak:
            if len(leak.plaintext) < 48:
                raise ValueError("Receiver leaked fewer than three blocks") from leak
            key = bytearray(16)
            for index in range(16):
                key[index] = (
                    leak.plaintext[index] ^ leak.plaintext[32 + index] ^ delta[index]
                )
            return bytes(key)
    raise ValueError("Receiver did not provide the required plaintext error")


def solve_manual() -> bytes:
    service = IvEqualsKeyService(key=bytes(range(16)))
    return recover_key_manual(service.encrypt_manual, service.validate_manual)


def solve() -> bytes:
    service = IvEqualsKeyService(key=bytes(range(16)))
    return recover_key(service.encrypt, service.validate)


def challenge27() -> bool:
    return solve() == solve_manual() == bytes(range(16))


def main() -> None:
    print(f"Recovered AES key: {solve().hex()}")


if __name__ == "__main__":
    main()
