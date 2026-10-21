"""CBC malleability: alter one ciphertext block to control the next plaintext."""

from collections.abc import Callable

from Python.entropy import SecureEntropy
from Python.Set1.Solution1_2 import fixed_xor
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import (
    aes128_cbc_decrypt,
    aes128_cbc_decrypt_manual,
    aes128_cbc_encrypt,
    aes128_cbc_encrypt_manual,
)
from Python.Set2.Solution2_15 import pkcs7_unpad, pkcs7_unpad_manual

PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"
ADMIN = b";admin=true;"


def quote_userdata_manual(data: bytes) -> bytes:
    safe = bytearray()
    for value in data:
        if value == ord(";"):
            safe.extend(b"%3B")
        elif value == ord("="):
            safe.extend(b"%3D")
        else:
            safe.append(value)
    return bytes(safe)


class CommentService:
    def __init__(self, *, key: bytes | None = None, iv: bytes | None = None):
        entropy = SecureEntropy()
        self._key = entropy.bytes(16) if key is None else bytes(key)
        self._iv = entropy.bytes(16) if iv is None else bytes(iv)
        if len(self._key) != 16 or len(self._iv) != 16:
            raise ValueError("Use a 16-byte key and IV")

    def encrypt(self, userdata: bytes) -> bytes:
        safe = userdata.replace(b";", b"%3B").replace(b"=", b"%3D")
        return aes128_cbc_encrypt(
            pkcs7_pad(PREFIX + safe + SUFFIX), self._key, self._iv
        )

    def encrypt_manual(self, userdata: bytes) -> bytes:
        safe = quote_userdata_manual(userdata)
        return aes128_cbc_encrypt_manual(
            pkcs7_pad_manual(PREFIX + safe + SUFFIX), self._key, self._iv
        )

    def is_admin(self, ciphertext: bytes) -> bool:
        try:
            raw = pkcs7_unpad(aes128_cbc_decrypt(ciphertext, self._key, self._iv))
        except ValueError:
            return False
        # Ciphertext tampering produces arbitrary bytes; no lossy text decoding.
        return ADMIN in raw

    def is_admin_manual(self, ciphertext: bytes) -> bool:
        try:
            raw = pkcs7_unpad_manual(
                aes128_cbc_decrypt_manual(ciphertext, self._key, self._iv)
            )
        except ValueError:
            return False
        return any(raw[i : i + len(ADMIN)] == ADMIN for i in range(len(raw)))


def forge_admin(encrypt: Callable[[bytes], bytes]) -> bytes:
    alignment = -len(PREFIX) % 16
    known = b"A" * 16
    desired = ADMIN + b"A" * (16 - len(ADMIN))
    ciphertext = bytearray(encrypt(b"A" * alignment + known * 2))
    start = (len(PREFIX) + alignment) // 16 * 16
    if len(ciphertext) < start + 32:
        raise ValueError("Unexpected comment oracle layout")
    ciphertext[start : start + 16] = fixed_xor(
        bytes(ciphertext[start : start + 16]), fixed_xor(known, desired)
    )
    return bytes(ciphertext)


def solve() -> bool:
    service = CommentService()
    return not service.is_admin(service.encrypt(ADMIN)) and service.is_admin(
        forge_admin(service.encrypt)
    )


def solve_manual() -> bool:
    service = CommentService()
    return not service.is_admin_manual(service.encrypt_manual(ADMIN)) and (
        service.is_admin_manual(forge_admin(service.encrypt_manual))
    )


def challenge16() -> bool:
    return solve() and solve_manual()


def main() -> None:
    print(
        "Direct injection rejected; forged CBC ciphertext accepted."
        if solve()
        else "Failed"
    )


if __name__ == "__main__":
    main()
