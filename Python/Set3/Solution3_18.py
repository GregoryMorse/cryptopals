"""AES-CTR with the challenge's little-endian nonce/counter and random access."""

from base64 import b64decode

from Python.Set1.aes128_manual import encrypt_ecb as aes128_ecb_encrypt_manual
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set1.Solution1_7 import aes128_ecb_encrypt

INPUT_BASE64 = (
    "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ=="
)
KEY = b"YELLOW SUBMARINE"
EXPECTED = b"Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby "
CAPACITY = 16 * 2**64


def aes128_ctr(data: bytes, key: bytes, nonce: int = 0, *, offset: int = 0) -> bytes:
    if len(key) != 16 or not 0 <= nonce < 2**64:
        raise ValueError("Use a 16-byte key and a 64-bit unsigned nonce")
    if offset < 0 or offset + len(data) > CAPACITY:
        raise ValueError("CTR byte range would wrap its 64-bit block counter")
    if not data:
        return b""
    first, skip = divmod(offset, 16)
    count = (skip + len(data) + 15) // 16
    counters = b"".join(
        nonce.to_bytes(8, "little") + counter.to_bytes(8, "little")
        for counter in range(first, first + count)
    )
    stream = aes128_ecb_encrypt(counters, key)[skip : skip + len(data)]
    return bytes(a ^ b for a, b in zip(data, stream, strict=True))


def little_endian64_manual(value: int) -> bytes:
    if not 0 <= value < 2**64:
        raise ValueError("Use a 64-bit unsigned counter word")
    return bytes((value >> (8 * index)) & 0xFF for index in range(8))


def aes128_ctr_manual(
    data: bytes, key: bytes, nonce: int = 0, *, offset: int = 0
) -> bytes:
    if len(key) != 16 or not 0 <= nonce < 2**64:
        raise ValueError("Use a 16-byte key and a 64-bit unsigned nonce")
    if offset < 0 or offset + len(data) > CAPACITY:
        raise ValueError("CTR byte range would wrap its 64-bit block counter")
    if not data:
        return b""
    first, skip = divmod(offset, 16)
    count = (skip + len(data) + 15) // 16
    counters = b"".join(
        little_endian64_manual(nonce) + little_endian64_manual(counter)
        for counter in range(first, first + count)
    )
    stream = aes128_ecb_encrypt_manual(counters, key)
    return bytes(data[index] ^ stream[skip + index] for index in range(len(data)))


def solve() -> bytes:
    return aes128_ctr(b64decode(INPUT_BASE64, validate=True), KEY)


def solve_manual() -> bytes:
    return aes128_ctr_manual(decode_base64_manual(INPUT_BASE64), KEY)


def challenge18() -> bool:
    ciphertext = b64decode(INPUT_BASE64, validate=True)
    manual_ciphertext = decode_base64_manual(INPUT_BASE64)
    return (
        ciphertext == manual_ciphertext
        and solve() == solve_manual() == EXPECTED
        and aes128_ctr(solve(), KEY) == ciphertext
        and aes128_ctr_manual(solve_manual(), KEY) == manual_ciphertext
    )


def main() -> None:
    print(solve().decode("ascii"))


if __name__ == "__main__":
    main()
