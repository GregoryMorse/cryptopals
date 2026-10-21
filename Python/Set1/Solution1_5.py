"""Repeating-key XOR over raw bytes; no implicit encoding or padding."""

from Python.Set1.Solution1_2 import encode_hex_manual

PLAINTEXT = (
    b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
)
KEY = b"ICE"
EXPECTED_HEX = (
    "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272"
    "a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f"
)


def repeating_key_xor(data: bytes, key: bytes, *, offset: int = 0) -> bytes:
    """An offset preserves keystream position when processing successive chunks."""
    if not key:
        raise ValueError("Repeating-key XOR requires a nonempty key")
    if offset < 0:
        raise ValueError("The keystream offset must be nonnegative")
    return bytes(
        value ^ key[(offset + index) % len(key)] for index, value in enumerate(data)
    )


def challenge5() -> bool:
    ciphertext = repeating_key_xor(PLAINTEXT, KEY)
    return (
        ciphertext.hex() == EXPECTED_HEX
        and encode_hex_manual(ciphertext) == EXPECTED_HEX
    )


def main() -> None:
    if not challenge5():
        raise SystemExit("Challenge 5 failed")
    print(repeating_key_xor(PLAINTEXT, KEY).hex())


if __name__ == "__main__":
    main()
