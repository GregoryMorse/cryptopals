"""GCM with manual GHASH and selectable manual or platform AES."""

from dataclasses import dataclass
from hmac import compare_digest

from Python.Set1.aes128_manual import encrypt_block as aes128_encrypt_block
from Python.Set8.gf128 import block_to_field, field_to_block, multiply

BLOCK = 16


def _aes_block(key: bytes, block: bytes, *, manual: bool = False) -> bytes:
    if len(key) not in (16, 24, 32) or len(block) != BLOCK:
        raise ValueError("AES key/block size is invalid")
    if manual:
        if len(key) != 16:
            raise ValueError("the manual AES route supports 128-bit keys")
        return aes128_encrypt_block(block, key)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def _blocks(data: bytes) -> tuple[bytes, ...]:
    blocks: list[bytes] = []
    for offset in range(0, len(data), BLOCK):
        padded = bytearray(BLOCK)
        chunk = data[offset : offset + BLOCK]
        for index in range(len(chunk)):
            padded[index] = chunk[index]
        blocks.append(bytes(padded))
    return tuple(blocks)


def _blocks_reference(data: bytes) -> tuple[bytes, ...]:
    return tuple(
        data[offset : offset + BLOCK].ljust(BLOCK, b"\0")
        for offset in range(0, len(data), BLOCK)
    )


def tag_equal_manual(left: bytes, right: bytes) -> bool:
    """Compare equal-length public-size tags without branching on their bytes."""
    if len(left) != len(right):
        return False
    difference = 0
    for a, b in zip(left, right, strict=True):
        difference |= a ^ b
    return difference == 0


def length_block(
    aad_bytes: int, ciphertext_bytes: int, *, manual: bool = False
) -> bytes:
    """Encode the two 64-bit bit lengths in the exact GHASH byte order."""
    if aad_bytes < 0 or ciphertext_bytes < 0:
        raise ValueError("GCM lengths must be nonnegative")
    if aad_bytes >= 1 << 61 or ciphertext_bytes >= 1 << 61:
        raise ValueError("GCM bit lengths must fit in 64 bits")
    aad_bits, ciphertext_bits = aad_bytes * 8, ciphertext_bytes * 8
    if manual:
        encoded = bytearray(16)
        for index in range(8):
            encoded[7 - index] = (aad_bits >> (8 * index)) & 0xFF
            encoded[15 - index] = (ciphertext_bits >> (8 * index)) & 0xFF
        return bytes(encoded)
    return aad_bits.to_bytes(8, "big") + ciphertext_bits.to_bytes(8, "big")


def ghash(
    authentication_key: int, aad: bytes, ciphertext: bytes, *,
    manual_controls: bool = False,
) -> int:
    state = 0
    length = length_block(len(aad), len(ciphertext), manual=manual_controls)
    if manual_controls:
        for block in _blocks(aad):
            state = multiply(
                state ^ block_to_field(block, manual_controls=True), authentication_key
            )
        for block in _blocks(ciphertext):
            state = multiply(
                state ^ block_to_field(block, manual_controls=True), authentication_key
            )
        return multiply(
            state ^ block_to_field(length, manual_controls=True), authentication_key
        )
    for block in (*_blocks_reference(aad), *_blocks_reference(ciphertext), length):
        state = multiply(
            state ^ block_to_field(block, manual_controls=False), authentication_key
        )
    return state


def _counter_block(nonce: bytes) -> bytes:
    if len(nonce) != 12:
        raise ValueError("these challenges use the 96-bit GCM nonce fast path")
    return nonce + b"\0\0\0\1"


def _increment32(block: bytes, *, manual_controls: bool = True) -> bytes:
    if len(block) != BLOCK:
        raise ValueError("GCM counters are exactly 16 bytes")
    if manual_controls:
        updated = bytearray(block)
        for index in range(15, 11, -1):
            updated[index] = (updated[index] + 1) & 0xFF
            if updated[index]:
                break
        return bytes(updated)
    return block[:12] + ((int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(
        4, "big"
    )


def ctr_crypt(key: bytes, nonce: bytes, data: bytes, *, manual: bool = False) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key/block size is invalid")
    if manual and len(key) != 16:
        raise ValueError("the manual AES route supports 128-bit keys")
    if (len(data) + BLOCK - 1) // BLOCK > (1 << 32) - 2:
        raise ValueError("GCM counter space exhausted")
    counter = _counter_block(nonce)
    if manual:
        result = bytearray()
        for offset in range(0, len(data), BLOCK):
            counter = _increment32(counter)
            stream = aes128_encrypt_block(counter, key)
            chunk = data[offset : offset + BLOCK]
            for index in range(len(chunk)):
                result.append(chunk[index] ^ stream[index])
        return bytes(result)
    counters = bytearray()
    for _offset in range(0, len(data), BLOCK):
        counter = _increment32(counter, manual_controls=False)
        counters.extend(counter)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    stream = encryptor.update(bytes(counters)) + encryptor.finalize()
    return bytes(
        left ^ right for left, right in zip(data, stream[: len(data)], strict=True)
    )


@dataclass(frozen=True)
class GcmPacket:
    nonce: bytes
    ciphertext: bytes
    aad: bytes
    tag: bytes


def encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    *,
    tag_bits: int = 128,
    manual: bool = False,
) -> GcmPacket:
    if tag_bits not in (32, 64, 96, 104, 112, 120, 128):
        raise ValueError("use a NIST-defined GCM tag length")
    ciphertext = ctr_crypt(key, nonce, plaintext, manual=manual)
    authentication_key = block_to_field(
        _aes_block(key, bytes(BLOCK), manual=manual), manual_controls=manual
    )
    mask = block_to_field(
        _aes_block(key, _counter_block(nonce), manual=manual), manual_controls=manual
    )
    full_tag = field_to_block(
        mask ^ ghash(authentication_key, aad, ciphertext, manual_controls=manual),
        manual_controls=manual,
    )
    return GcmPacket(nonce, ciphertext, aad, full_tag[: tag_bits // 8])


def authenticate(key: bytes, packet: GcmPacket, *, manual: bool = False) -> bool:
    expected = encrypt(
        key,
        packet.nonce,
        ctr_crypt(key, packet.nonce, packet.ciphertext, manual=manual),
        packet.aad,
        tag_bits=len(packet.tag) * 8,
        manual=manual,
    )
    tags_match = (
        tag_equal_manual(expected.tag, packet.tag)
        if manual
        else compare_digest(expected.tag, packet.tag)
    )
    return expected.ciphertext == packet.ciphertext and tags_match


def authentication_key(key: bytes, *, manual: bool = False) -> int:
    return block_to_field(
        _aes_block(key, bytes(BLOCK), manual=manual), manual_controls=manual
    )
