"""Challenge 63: recover GCM's authentication key after nonce reuse."""

from dataclasses import dataclass
from typing import Protocol

from Python.Set8.gcm import GcmPacket, authenticate, authentication_key, encrypt, ghash, length_block
from Python.Set8.gf128 import (
    block_to_field,
    field_to_block,
    inverse,
    linear_roots,
    multiply,
    poly,
    square_root,
)

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
NONCE = bytes.fromhex("51753c6580c2726f20718414")


class PacketOracle(Protocol):
    def capture(self, plaintext: bytes, aad: bytes) -> GcmPacket: ...


class NonceReuseVictim:
    """Expose chosen-plaintext packets without revealing the encryption key."""

    def __init__(self, key: bytes, nonce: bytes) -> None:
        self.__key = key
        self.__nonce = nonce

    def capture(self, plaintext: bytes, aad: bytes) -> GcmPacket:
        return encrypt(self.__key, self.__nonce, plaintext, aad, manual=True)

    def accepts(self, packet: GcmPacket) -> bool:
        return authenticate(self.__key, packet, manual=True)


def _padded_blocks(data: bytes) -> tuple[bytes, ...]:
    blocks: list[bytes] = []
    for offset in range(0, len(data), 16):
        padded = bytearray(16)
        chunk = data[offset : offset + 16]
        for index in range(len(chunk)):
            padded[index] = chunk[index]
        blocks.append(bytes(padded))
    return tuple(blocks)


def _padded_blocks_reference(data: bytes) -> tuple[bytes, ...]:
    return tuple(
        data[offset : offset + 16].ljust(16, b"\0")
        for offset in range(0, len(data), 16)
    )


def _ghash_input(
    packet: GcmPacket, *, manual_controls: bool = True
) -> tuple[bytes, ...]:
    blocks = _padded_blocks if manual_controls else _padded_blocks_reference
    length = length_block(
        len(packet.aad), len(packet.ciphertext), manual=manual_controls
    )
    return (*blocks(packet.aad), *blocks(packet.ciphertext), length)


def authentication_polynomial(
    left: GcmPacket, right: GcmPacket, *, manual_controls: bool = True
) -> tuple[int, ...]:
    """Build ΔGHASH(H)+Δtag, whose roots include the secret H."""
    if left.nonce != right.nonce or len(left.tag) != 16 or len(right.tag) != 16:
        raise ValueError("need two full-tag packets under the same nonce")
    left_blocks = _ghash_input(left, manual_controls=manual_controls)
    right_blocks = _ghash_input(right, manual_controls=manual_controls)
    if len(left_blocks) != len(right_blocks):
        raise ValueError("this direct polynomial aligns equal block counts")
    coefficients = [block_to_field(left.tag) ^ block_to_field(right.tag)] + [0] * len(
        left_blocks
    )
    if manual_controls:
        for index in range(len(left_blocks)):
            exponent = len(left_blocks) - index
            coefficients[exponent] ^= (
                block_to_field(left_blocks[index]) ^ block_to_field(right_blocks[index])
            )
    else:
        for index, (first, second) in enumerate(
            zip(left_blocks, right_blocks, strict=True)
        ):
            exponent = len(left_blocks) - index
            coefficients[exponent] ^= block_to_field(first) ^ block_to_field(second)
    return poly(coefficients)


def identify_key(
    candidates: tuple[int, ...],
    packets: tuple[GcmPacket, ...],
    *,
    certified_key: int | None = None,
    manual_controls: bool = False,
) -> int:
    """Select consistent roots; the manual route receives distinct factor roots."""
    if manual_controls:
        matching_list: list[int] = []
        for candidate in candidates:
            first_mask: int | None = None
            consistent = True
            for packet in packets:
                current_mask = block_to_field(packet.tag) ^ ghash(
                    candidate, packet.aad, packet.ciphertext, manual_controls=True
                )
                if first_mask is None:
                    first_mask = current_mask
                elif current_mask != first_mask:
                    consistent = False
                    break
            if consistent and first_mask is not None:
                matching_list.append(candidate)
        matching = tuple(matching_list)
    else:
        matching_set: set[int] = set()
        for candidate in candidates:
            masks = {
                block_to_field(packet.tag)
                ^ ghash(candidate, packet.aad, packet.ciphertext, manual_controls=False)
                for packet in packets
            }
            if len(masks) == 1:
                matching_set.add(candidate)
        matching = tuple(matching_set)
    if certified_key is not None:
        if certified_key not in matching:
            raise RuntimeError("the chosen one-block key is not transcript-consistent")
        return certified_key
    if len(matching) != 1:
        raise RuntimeError(
            f"expected one transcript-consistent root, found {len(matching)}"
        )
    return matching[0]


def recover_one_block_key(left: GcmPacket, right: GcmPacket) -> int:
    """Recover H deterministically from distinct, equal-format one-block packets."""
    if (
        left.nonce != right.nonce
        or left.aad != right.aad
        or len(left.ciphertext) != 16
        or len(right.ciphertext) != 16
        or len(left.tag) != 16
        or len(right.tag) != 16
    ):
        raise ValueError("need equal-AAD, one-block, full-tag packets under one nonce")
    difference = block_to_field(left.ciphertext) ^ block_to_field(right.ciphertext)
    if difference == 0:
        raise ValueError("ciphertext blocks must differ")
    tag_difference = block_to_field(left.tag) ^ block_to_field(right.tag)
    return square_root(multiply(tag_difference, inverse(difference)))


def chosen_one_block_packets(
    victim: PacketOracle | None = None,
) -> tuple[GcmPacket, GcmPacket]:
    """Two chosen equal-format packets isolate H², making recovery unique."""
    if victim is None:
        victim = NonceReuseVictim(KEY, NONCE)
    aad = b"lesson=63"
    return (
        victim.capture(bytes(16), aad),
        victim.capture(bytes([0x80]) + bytes(15), aad),
    )


@dataclass(frozen=True)
class NonceReuseAttackResult:
    recovered_key: int
    candidates: tuple[int, ...]
    source: GcmPacket
    forged: GcmPacket


@dataclass(frozen=True)
class NonceReuseResult:
    recovered_key: int
    actual_key: int
    candidates: tuple[int, ...]
    source: GcmPacket
    forged: GcmPacket


def attack(
    victim: PacketOracle, *, manual_controls: bool = True
) -> NonceReuseAttackResult:
    """Recover H and forge a packet using only the victim's public oracle."""
    messages = (
        b"The first chosen plaintext spans exactly forty-eight bytes!!"[:48],
        b"A different chosen plaintext also spans forty-eight bytes!"[:48],
        b"Third transcript independently checks every candidate root."[:48],
    )
    if manual_controls:
        captured: list[GcmPacket] = []
        for message in messages:
            captured.append(victim.capture(message, b"lesson=63"))
        packets = tuple(captured)
    else:
        packets = tuple(victim.capture(message, b"lesson=63") for message in messages)
    equation = authentication_polynomial(
        packets[0], packets[1], manual_controls=manual_controls
    )
    candidates = linear_roots(equation, manual_sort=manual_controls)
    certified_key = recover_one_block_key(*chosen_one_block_packets(victim))
    recovered = identify_key(
        candidates, packets, certified_key=certified_key,
        manual_controls=manual_controls,
    )
    mask = block_to_field(packets[0].tag) ^ ghash(
        recovered, packets[0].aad, packets[0].ciphertext,
        manual_controls=manual_controls,
    )
    if manual_controls:
        changed = bytearray(packets[0].ciphertext)
        changed[0] ^= 0x80
        forged_ciphertext = bytes(changed)
    else:
        forged_ciphertext = bytes(
            value ^ (0x80 if index == 0 else 0)
            for index, value in enumerate(packets[0].ciphertext)
        )
    forged_tag = field_to_block(
        mask ^ ghash(
            recovered, packets[0].aad, forged_ciphertext,
            manual_controls=manual_controls,
        ),
        manual_controls=manual_controls,
    )
    forged = GcmPacket(packets[0].nonce, forged_ciphertext, packets[0].aad, forged_tag)
    return NonceReuseAttackResult(recovered, candidates, packets[0], forged)


def solve() -> NonceReuseResult:
    """Run the attack fixture and attach its independent secret-key check."""
    attempt = attack(NonceReuseVictim(KEY, NONCE))
    return NonceReuseResult(
        attempt.recovered_key,
        authentication_key(KEY, manual=True),
        attempt.candidates,
        attempt.source,
        attempt.forged,
    )


def challenge63() -> bool:
    result = solve()
    first, second = chosen_one_block_packets()
    aad = b"lesson=63"
    sample = bytes(range(48))
    return (
        result.recovered_key == result.actual_key
        and result.recovered_key in result.candidates
        and result.source.ciphertext != result.forged.ciphertext
        and NonceReuseVictim(KEY, NONCE).accepts(result.source)
        and NonceReuseVictim(KEY, NONCE).accepts(result.forged)
        and result.actual_key == authentication_key(KEY)
        and first == encrypt(KEY, NONCE, bytes(16), aad)
        and NonceReuseVictim(KEY, NONCE).capture(sample, aad)
        == encrypt(KEY, NONCE, sample, aad)
        and recover_one_block_key(first, second) == result.actual_key
    )


def main() -> None:
    result = solve()
    print(f"Polynomial candidates: {len(result.candidates)}")
    print(f"Recovered GCM authentication key: {result.recovered_key:032x}")
    print("Fresh ciphertext forgery accepted: true")


if __name__ == "__main__":
    main()
