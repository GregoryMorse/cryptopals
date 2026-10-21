"""Forge a CTR administrator comment without knowing its private key."""

from collections.abc import Callable

from Python.entropy import Entropy, SecureEntropy
from Python.Set2.Solution2_16 import ADMIN, PREFIX, SUFFIX, quote_userdata_manual
from Python.Set3.Solution3_18 import aes128_ctr, aes128_ctr_manual


class CtrCommentService:
    def __init__(
        self,
        *,
        key: bytes | None = None,
        nonce: int = 0,
        entropy: Entropy | None = None,
    ):
        self._key = (
            bytes(key) if key is not None else (entropy or SecureEntropy()).bytes(16)
        )
        self._nonce = nonce
        aes128_ctr(b"", self._key, self._nonce)

    def encrypt(self, data: bytes) -> bytes:
        quoted = data.replace(b";", b"%3B").replace(b"=", b"%3D")
        return aes128_ctr(PREFIX + quoted + SUFFIX, self._key, self._nonce)

    def encrypt_manual(self, data: bytes) -> bytes:
        quoted = quote_userdata_manual(data)
        return aes128_ctr_manual(PREFIX + quoted + SUFFIX, self._key, self._nonce)

    def is_admin_manual(self, ciphertext: bytes) -> bool:
        raw = aes128_ctr_manual(ciphertext, self._key, self._nonce)
        for offset in range(len(raw) - len(ADMIN) + 1):
            if raw[offset : offset + len(ADMIN)] == ADMIN:
                return True
        return False

    def is_admin(self, ciphertext: bytes) -> bool:
        return ADMIN in aes128_ctr(ciphertext, self._key, self._nonce)


def forge_admin(encrypt: Callable[[bytes], bytes]) -> bytes:
    known = b"A" * len(ADMIN)
    ciphertext = bytearray(encrypt(known))
    if len(ciphertext) < len(PREFIX) + len(known):
        raise ValueError("Comment ciphertext is too short")
    for index, (before, after) in enumerate(
        zip(known, ADMIN, strict=True), len(PREFIX)
    ):
        ciphertext[index] ^= before ^ after
    return bytes(ciphertext)


def forge_admin_manual(encrypt: Callable[[bytes], bytes]) -> bytes:
    known = bytes([ord("A")] * len(ADMIN))
    ciphertext = bytearray(encrypt(known))
    if len(ciphertext) < len(PREFIX) + len(known):
        raise ValueError("Comment ciphertext is too short")
    for index in range(len(ADMIN)):
        ciphertext[len(PREFIX) + index] ^= known[index] ^ ADMIN[index]
    return bytes(ciphertext)


def solve_manual() -> tuple[bool, bool]:
    service = CtrCommentService(key=bytes(range(16)))
    return service.is_admin_manual(service.encrypt_manual(ADMIN)), (
        service.is_admin_manual(forge_admin_manual(service.encrypt_manual))
    )


def solve() -> tuple[bool, bool]:
    service = CtrCommentService(key=bytes(range(16)))
    return service.is_admin(service.encrypt(ADMIN)), service.is_admin(
        forge_admin(service.encrypt)
    )


def challenge26() -> bool:
    return solve() == solve_manual() == (False, True)


def main() -> None:
    direct, forged = solve()
    print(f"Direct admin: {str(direct).lower()}")
    print(f"Forged admin: {str(forged).lower()}")


if __name__ == "__main__":
    main()
