"""Recover an arbitrary fixed suffix from an encryption-only ECB oracle."""

from base64 import b64decode
from collections.abc import Callable

from Python.entropy import SecureEntropy
from Python.Set1.aes128_manual import encrypt_ecb as aes128_ecb_encrypt_manual
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set1.Solution1_7 import aes128_ecb_encrypt
from Python.Set1.Solution1_8 import repeated_block_pairs
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual

SECRET_BASE64 = (
    "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
    "YnkK"
)
DEFAULT_SECRET = b64decode(SECRET_BASE64, validate=True)
DEFAULT_SECRET_MANUAL = decode_base64_manual(SECRET_BASE64)
Encrypt = Callable[[bytes], bytes]


class SuffixOracle:
    """The service owns a fixed key and secret; the attacker gets encrypt only."""

    def __init__(
        self,
        secret: bytes = DEFAULT_SECRET,
        *,
        key: bytes | None = None,
        prefix: bytes = b"",
    ):
        self._key = SecureEntropy().bytes(16) if key is None else bytes(key)
        if len(self._key) != 16:
            raise ValueError("Use a 16-byte AES key")
        self._secret, self._prefix = bytes(secret), bytes(prefix)

    def encrypt(self, data: bytes) -> bytes:
        return aes128_ecb_encrypt(
            pkcs7_pad(self._prefix + data + self._secret), self._key
        )

    def encrypt_manual(self, data: bytes) -> bytes:
        return aes128_ecb_encrypt_manual(
            pkcs7_pad_manual(self._prefix + data + self._secret), self._key
        )


def discover_block_size(encrypt: Encrypt, *, max_probe: int = 256) -> int:
    initial = len(encrypt(b""))
    for count in range(1, max_probe + 1):
        size = len(encrypt(b"A" * count)) - initial
        if size > 0:
            return size
    raise ValueError("No block-size growth found; expected a stable padded oracle")


class ByteAtATimeAttacker:
    def __init__(self, encrypt: Encrypt, *, manual: bool = False):
        self._encrypt = encrypt
        self._manual = manual

    def recover(self) -> bytes:
        encrypt = self._encrypt
        size = discover_block_size(encrypt)
        probe = encrypt(b"A" * (size * 4))
        if self._manual:
            blocks = [probe[i : i + size] for i in range(0, len(probe), size)]
            ecb = any(
                blocks[i] == blocks[j]
                for i in range(len(blocks))
                for j in range(i + 1, len(blocks))
            )
        else:
            ecb = bool(repeated_block_pairs(probe, size))
        if not ecb:
            raise ValueError("The oracle does not expose repeated ECB blocks")
        initial = len(encrypt(b""))
        growth = next(
            (n for n in range(1, size + 1) if len(encrypt(b"A" * n)) > initial),
            None,
        )
        if growth is None:
            raise ValueError("Oracle length changes are inconsistent")
        secret_length = initial - growth
        recovered = bytearray()
        for index in range(secret_length):
            fill = b"A" * (size - 1 - index % size)
            block_start = index // size * size
            target = encrypt(fill)[block_start : block_start + size]
            context = (fill + recovered)[-(size - 1) :] if size > 1 else b""
            # ECB independence lets all 256 candidate blocks share one request.
            candidates = b"".join(context + bytes([value]) for value in range(256))
            dictionary = encrypt(candidates)
            matches = [
                value
                for value in range(256)
                if dictionary[value * size : (value + 1) * size] == target
            ]
            if len(matches) != 1:
                raise ValueError(
                    "Oracle key/prefix changed or candidate block was absent"
                )
            recovered.append(matches[0])
        return bytes(recovered)


def solve() -> bytes:
    oracle = SuffixOracle()
    return ByteAtATimeAttacker(oracle.encrypt).recover()


def solve_manual() -> bytes:
    oracle = SuffixOracle(secret=DEFAULT_SECRET_MANUAL)
    return ByteAtATimeAttacker(oracle.encrypt_manual, manual=True).recover()


def challenge12() -> bool:
    return solve() == DEFAULT_SECRET == DEFAULT_SECRET_MANUAL == solve_manual()


def main() -> None:
    print(solve().decode("ascii"), end="")


if __name__ == "__main__":
    main()
