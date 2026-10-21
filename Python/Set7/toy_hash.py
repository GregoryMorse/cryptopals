"""Small AES-based Merkle-Damgard hashes for collision demonstrations."""

from dataclasses import dataclass
from itertools import product

from Python.Set1.aes128_manual import encrypt_ecb as aes128_ecb_encrypt_manual
from Python.Set1.Solution1_7 import aes128_ecb_encrypt

BLOCK_SIZE = 16


def counter_block(value: int, *, domain: int = 0) -> bytes:
    if not 0 <= domain < 256 or not 0 <= value < 1 << 120:
        raise ValueError("Counter block fields are out of range")
    return bytes([domain]) + value.to_bytes(15, "big")


@dataclass(frozen=True)
class ToyHash:
    state_bytes: int
    initial: bytes | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.state_bytes <= BLOCK_SIZE:
            raise ValueError("State size must be in 1..16 bytes")
        initial = (
            bytes(self.state_bytes) if self.initial is None else bytes(self.initial)
        )
        if len(initial) != self.state_bytes:
            raise ValueError("Initial state has the wrong width")
        object.__setattr__(self, "initial", initial)

    def compress(self, state: bytes, block: bytes) -> bytes:
        if len(state) != self.state_bytes or len(block) != BLOCK_SIZE:
            raise ValueError("Compression needs one state and one complete block")
        key = state + bytes(BLOCK_SIZE - self.state_bytes)
        return aes128_ecb_encrypt(block, key)[: self.state_bytes]

    def compress_manual(self, state: bytes, block: bytes) -> bytes:
        if len(state) != self.state_bytes or len(block) != BLOCK_SIZE:
            raise ValueError("Compression needs one state and one complete block")
        key = bytearray(BLOCK_SIZE)
        for index, value in enumerate(state):
            key[index] = value
        return aes128_ecb_encrypt_manual(block, bytes(key))[: self.state_bytes]

    def state_manual(self, blocks: bytes, initial: bytes | None = None) -> bytes:
        if len(blocks) % BLOCK_SIZE:
            raise ValueError("Hash-state input must contain complete blocks")
        state = self.initial if initial is None else initial
        if state is None or len(state) != self.state_bytes:
            raise ValueError("Initial state has the wrong width")
        for offset in range(0, len(blocks), BLOCK_SIZE):
            state = self.compress_manual(state, blocks[offset : offset + BLOCK_SIZE])
        return state

    def state(self, blocks: bytes, initial: bytes | None = None) -> bytes:
        if len(blocks) % BLOCK_SIZE:
            raise ValueError("Hash-state input must contain complete blocks")
        state = self.initial if initial is None else initial
        if state is None or len(state) != self.state_bytes:
            raise ValueError("Initial state has the wrong width")
        for offset in range(0, len(blocks), BLOCK_SIZE):
            state = self.compress(state, blocks[offset : offset + BLOCK_SIZE])
        return state

    @staticmethod
    def padding(length: int) -> bytes:
        if not 0 <= length < 1 << 61:
            raise ValueError("Length must fit the 64-bit bit-count field")
        result = b"\x80" + bytes((-length - 9) % BLOCK_SIZE)
        return result + (8 * length).to_bytes(8, "big")

    @staticmethod
    def padding_manual(length: int) -> bytes:
        if not 0 <= length < 1 << 61:
            raise ValueError("Length must fit the 64-bit bit-count field")
        zero_count = (-length - 9) % BLOCK_SIZE
        output = bytearray(1 + zero_count + 8)
        output[0] = 0x80
        bit_count = length * 8
        for index in range(8):
            output[len(output) - 1 - index] = bit_count & 255
            bit_count >>= 8
        return bytes(output)

    def digest(self, message: bytes) -> bytes:
        return self.state(message + self.padding(len(message)))

    def digest_manual(self, message: bytes) -> bytes:
        return self.state_manual(message + self.padding_manual(len(message)))


def counter_block_manual(value: int, *, domain: int = 0) -> bytes:
    if not 0 <= domain < 256 or not 0 <= value < 1 << 120:
        raise ValueError("Counter block fields are out of range")
    block = bytearray(BLOCK_SIZE)
    block[0] = domain
    for index in range(BLOCK_SIZE - 1, 0, -1):
        block[index] = value & 255
        value >>= 8
    return bytes(block)


def state_index_manual(data: bytes) -> int:
    value = 0
    for byte in data:
        value = value * 256 + byte
    return value


def same_state_collision_manual(
    toy: ToyHash, state: bytes, *, domain: int
) -> tuple[bytes, bytes, bytes, int]:
    if toy.state_bytes > 2:
        raise ValueError("Manual search supports at most 16 state bits")
    seen: list[bytes | None] = [None] * (1 << (8 * toy.state_bytes))
    for value in range(len(seen) + 1):
        block = counter_block_manual(value, domain=domain)
        output = toy.compress_manual(state, block)
        index = state_index_manual(output)
        prior = seen[index]
        if prior is not None and prior != block:
            return prior, block, output, value + 1
        seen[index] = block
    raise RuntimeError("Pigeonhole collision search did not collide")


def materialize_multicollision_manual(
    pairs: list[tuple[bytes, bytes]],
) -> list[bytes]:
    messages = [b""]
    for left, right in pairs:
        expanded: list[bytes] = []
        for message in messages:
            expanded.append(message + left)
            expanded.append(message + right)
        messages = expanded
    return messages


def same_state_collision(
    toy: ToyHash, state: bytes, *, domain: int
) -> tuple[bytes, bytes, bytes, int]:
    """Deterministic birthday search; exhaustion is bounded by pigeonhole."""
    seen: dict[bytes, bytes] = {}
    calls = 0
    for value in range((1 << (8 * toy.state_bytes)) + 1):
        block = counter_block(value, domain=domain)
        output = toy.compress(state, block)
        calls += 1
        prior = seen.get(output)
        if prior is not None and prior != block:
            return prior, block, output, calls
        seen[output] = block
    raise RuntimeError("Pigeonhole collision search did not collide")


def cross_state_collision(
    toy: ToyHash, left: bytes, right: bytes, *, domain: int
) -> tuple[bytes, bytes, bytes, int]:
    """Meet two compression-function images with a deterministic search."""
    limit = 1 << (4 * toy.state_bytes)
    while limit <= 1 << (8 * toy.state_bytes):
        seen: dict[bytes, bytes] = {}
        for value in range(limit):
            block = counter_block(value, domain=domain)
            seen.setdefault(toy.compress(left, block), block)
        for value in range(limit):
            block = counter_block(value, domain=domain ^ 0x80)
            output = toy.compress(right, block)
            if output in seen:
                return seen[output], block, output, 2 * limit
        limit *= 2
    raise RuntimeError("The two compression images did not meet")


def cross_state_collision_manual(
    toy: ToyHash, left: bytes, right: bytes, *, domain: int
) -> tuple[bytes, bytes, bytes, int]:
    """Explicit array-indexed two-image search; no hash map or AES library."""
    if toy.state_bytes > 2:
        raise ValueError("Manual search supports at most 16 state bits")
    limit = 1 << (4 * toy.state_bytes)
    maximum = 1 << (8 * toy.state_bytes)
    while limit <= maximum:
        seen: list[bytes | None] = [None] * maximum
        for value in range(limit):
            block = counter_block_manual(value, domain=domain)
            index = state_index_manual(toy.compress_manual(left, block))
            if seen[index] is None:
                seen[index] = block
        for value in range(limit):
            block = counter_block_manual(value, domain=domain ^ 0x80)
            output = toy.compress_manual(right, block)
            prior = seen[state_index_manual(output)]
            if prior is not None:
                return prior, block, output, 2 * limit
        limit *= 2
    raise RuntimeError("The two compression images did not meet")


def materialize_multicollision(pairs: list[tuple[bytes, bytes]]) -> list[bytes]:
    return [b"".join(choice) for choice in product(*pairs)]
