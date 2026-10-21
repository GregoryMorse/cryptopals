"""PKCS#7 padding: always append 1..block_size identical count bytes."""

INPUT = b"YELLOW SUBMARINE"
EXPECTED = INPUT + b"\x04" * 4


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    if not 1 <= block_size <= 255:
        raise ValueError("PKCS#7 block size must be in 1..255")
    count = block_size - len(data) % block_size
    return data + bytes([count]) * count


def pkcs7_pad_manual(data: bytes, block_size: int = 16) -> bytes:
    if not 1 <= block_size <= 255:
        raise ValueError("PKCS#7 block size must be in 1..255")
    count = block_size - len(data) % block_size
    result = bytearray(len(data) + count)
    for index, value in enumerate(data):
        result[index] = value
    for index in range(len(data), len(result)):
        result[index] = count
    return bytes(result)


def challenge9() -> bool:
    return pkcs7_pad(INPUT, 20) == EXPECTED and pkcs7_pad_manual(INPUT, 20) == EXPECTED


def main() -> None:
    print(pkcs7_pad(INPUT, 20).hex())


if __name__ == "__main__":
    main()
