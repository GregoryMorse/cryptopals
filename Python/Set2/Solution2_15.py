"""Validate the entire PKCS#7 suffix before removing it."""


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not 1 <= block_size <= 255:
        raise ValueError("PKCS#7 block size must be in 1..255")
    if not data or len(data) % block_size:
        raise ValueError("Padded input must contain complete, nonempty blocks")
    count = data[-1]
    if not 1 <= count <= block_size or data[-count:] != bytes([count]) * count:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-count]


def pkcs7_unpad_manual(data: bytes, block_size: int = 16) -> bytes:
    """Inspect every padding byte directly, matching the Lean suffix predicate."""
    if not 1 <= block_size <= 255:
        raise ValueError("PKCS#7 block size must be in 1..255")
    if not data or len(data) % block_size:
        raise ValueError("Padded input must contain complete, nonempty blocks")
    count = data[-1]
    if not 1 <= count <= block_size:
        raise ValueError("Invalid PKCS#7 padding")
    for offset in range(1, count + 1):
        if data[-offset] != count:
            raise ValueError("Invalid PKCS#7 padding")
    return data[:-count]


def challenge15() -> bool:
    for unpad in (pkcs7_unpad, pkcs7_unpad_manual):
        if unpad(b"ICE ICE BABY" + b"\x04" * 4) != b"ICE ICE BABY":
            return False
        for invalid in (
            b"ICE ICE BABY" + b"\x05" * 4,
            b"ICE ICE BABY\x01\x02\x03\x04",
        ):
            try:
                unpad(invalid)
            except ValueError:
                continue
            return False
    return True


def main() -> None:
    if not challenge15():
        raise SystemExit("Challenge 15 failed")
    print("Valid padding accepted; both malformed suffixes rejected.")


if __name__ == "__main__":
    main()
