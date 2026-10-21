"""Recover CTR plaintext through a bounded ciphertext-edit callback."""

from collections.abc import Callable
from hashlib import sha256

from Python.data import DATA, read_base64
from Python.entropy import Entropy, SecureEntropy
from Python.Set1.aes128_manual import decrypt_ecb as aes128_ecb_decrypt_manual
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set1.Solution1_7 import EXPECTED_RAW_SHA256, aes128_ecb_decrypt
from Python.Set3.Solution3_18 import aes128_ctr, aes128_ctr_manual


class CtrEditService:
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
        return aes128_ctr(data, self._key, self._nonce)

    def encrypt_manual(self, data: bytes) -> bytes:
        return aes128_ctr_manual(data, self._key, self._nonce)

    def edit_manual(self, ciphertext: bytes, offset: int, replacement: bytes) -> bytes:
        if (
            not 0 <= offset <= len(ciphertext)
            or len(replacement) > len(ciphertext) - offset
        ):
            raise ValueError("An edit must stay inside the existing ciphertext")
        result = bytearray(ciphertext)
        changed = aes128_ctr_manual(replacement, self._key, self._nonce, offset=offset)
        for index in range(len(replacement)):
            result[offset + index] = changed[index]
        return bytes(result)

    def edit(self, ciphertext: bytes, offset: int, replacement: bytes) -> bytes:
        if (
            not 0 <= offset <= len(ciphertext)
            or len(replacement) > len(ciphertext) - offset
        ):
            raise ValueError("An edit must stay inside the existing ciphertext")
        return (
            ciphertext[:offset]
            + aes128_ctr(replacement, self._key, self._nonce, offset=offset)
            + ciphertext[offset + len(replacement) :]
        )


def recover_plaintext(
    ciphertext: bytes,
    edit: Callable[[bytes, int, bytes], bytes],
    *,
    chunk_size: int | None = None,
) -> bytes:
    """Writing zeros reveals the corresponding stream; no key or decrypt access."""
    size = len(ciphertext) or 1 if chunk_size is None else chunk_size
    if size <= 0:
        raise ValueError("Chunk size must be positive")
    result = bytearray()
    for offset in range(0, len(ciphertext), size):
        count = min(size, len(ciphertext) - offset)
        edited = edit(ciphertext, offset, bytes(count))
        if len(edited) != len(ciphertext):
            raise ValueError("Edit callback changed the ciphertext length")
        result.extend(
            a ^ b
            for a, b in zip(
                ciphertext[offset : offset + count],
                edited[offset : offset + count],
                strict=True,
            )
        )
    return bytes(result)


def recover_plaintext_manual(
    ciphertext: bytes,
    edit: Callable[[bytes, int, bytes], bytes],
    *,
    chunk_size: int | None = None,
) -> bytes:
    size = (len(ciphertext) or 1) if chunk_size is None else chunk_size
    if size <= 0:
        raise ValueError("Chunk size must be positive")
    result = bytearray(len(ciphertext))
    for offset in range(0, len(ciphertext), size):
        count = min(size, len(ciphertext) - offset)
        edited = edit(ciphertext, offset, bytes(count))
        if len(edited) != len(ciphertext):
            raise ValueError("Edit callback changed the ciphertext length")
        for index in range(offset, offset + count):
            result[index] = ciphertext[index] ^ edited[index]
    return bytes(result)


def original_plaintext_manual() -> bytes:
    encoded = (DATA / "25.txt").read_text(encoding="ascii")
    encoded = encoded.replace("\r", "").replace("\n", "")
    return aes128_ecb_decrypt_manual(
        decode_base64_manual(encoded), b"YELLOW SUBMARINE"
    )


def original_plaintext() -> bytes:
    return aes128_ecb_decrypt(read_base64(DATA / "25.txt"), b"YELLOW SUBMARINE")


def solve() -> bytes:
    service = CtrEditService(key=bytes(range(16)))
    return recover_plaintext(service.encrypt(original_plaintext()), service.edit)


def challenge25() -> bool:
    service = CtrEditService(key=bytes(range(16)))
    manual = original_plaintext_manual()
    ciphertext = service.encrypt_manual(manual)
    recovered = recover_plaintext_manual(ciphertext, service.edit_manual)
    return (
        sha256(solve()).hexdigest() == EXPECTED_RAW_SHA256
        and manual == original_plaintext()
        and ciphertext == service.encrypt(manual)
        and recovered == manual
    )


def main() -> None:
    print(solve().decode("ascii"))


if __name__ == "__main__":
    main()
