"""Kelsey-Schneier expandable-message second-preimage attack."""

from dataclasses import dataclass
from functools import cache

from Python.Set7.toy_hash import (
    BLOCK_SIZE,
    ToyHash,
    counter_block,
    counter_block_manual,
    cross_state_collision,
    cross_state_collision_manual,
    state_index_manual,
)


@dataclass(frozen=True)
class ExpandableStage:
    short: bytes
    long: bytes
    state: bytes


@dataclass(frozen=True)
class SecondPreimage:
    original: bytes
    forged: bytes
    digest: bytes
    bridge_index: int
    expandable_blocks: int
    compression_calls: int


def build_expandable(
    toy: ToyHash, levels: int, *, manual: bool = False
) -> tuple[list[ExpandableStage], bytes, int]:
    if not 1 <= levels <= 12:
        raise ValueError("Use 1..12 expandable-message levels")
    state = toy.initial
    if state is None:
        raise RuntimeError("Toy hash initial state is unavailable")
    stages: list[ExpandableStage] = []
    calls = 0
    for level in range(levels):
        dummy_count = 1 << (levels - level - 1)
        counter = counter_block_manual if manual else counter_block
        dummy_bytes = bytearray()
        for index in range(dummy_count):
            dummy_bytes.extend(counter(index, domain=0x40 + level))
        dummy = bytes(dummy_bytes)
        long_state = (toy.state_manual if manual else toy.state)(dummy, state)
        collision = cross_state_collision_manual if manual else cross_state_collision
        short, tail, state, work = collision(
            toy, state, long_state, domain=0x10 + level
        )
        stages.append(ExpandableStage(short, dummy + tail, state))
        calls += work + dummy_count
    return stages, state, calls


def expand_to(
    stages: list[ExpandableStage], block_count: int, *, manual: bool = False
) -> bytes:
    minimum = len(stages)
    maximum = minimum + (1 << minimum) - 1
    if not minimum <= block_count <= maximum:
        raise ValueError("Requested length is outside the expandable range")
    extra = block_count - minimum
    parts = []
    for index, stage in enumerate(stages):
        bit = 1 << (minimum - index - 1)
        parts.append(stage.long if extra & bit else stage.short)
    if manual:
        output = bytearray()
        for part in parts:
            output.extend(part)
        result = bytes(output)
    else:
        result = b"".join(parts)
    if len(result) // BLOCK_SIZE != block_count:
        raise RuntimeError("Expandable-message length accounting failed")
    return result


def _solve(levels: int, *, manual: bool) -> SecondPreimage:
    toy = ToyHash(2)
    target_blocks = 1 << levels
    counter = counter_block_manual if manual else counter_block
    original_bytes = bytearray()
    for index in range(target_blocks):
        original_bytes.extend(counter(index, domain=0x60))
    original = bytes(original_bytes)
    stages, expandable_state, calls = build_expandable(toy, levels, manual=manual)

    state = toy.initial
    if state is None:
        raise RuntimeError("Toy hash initial state is unavailable")
    targets: dict[bytes, int] = {}
    targets_manual = [-1] * (1 << 16) if manual else []
    compress = toy.compress_manual if manual else toy.compress
    for index in range(1, target_blocks):
        state = compress(state, original[(index - 1) * BLOCK_SIZE : index * BLOCK_SIZE])
        if index > levels:
            if manual:
                targets_manual[state_index_manual(state)] = index
            else:
                targets[state] = index

    bridge = None
    bridge_index = -1
    for value in range((1 << (8 * toy.state_bytes)) + 1):
        candidate = counter(value, domain=0x70)
        output = compress(expandable_state, candidate)
        calls += 1
        found = (
            targets_manual[state_index_manual(output)]
            if manual
            else targets.get(output, -1)
        )
        if found >= 0:
            bridge, bridge_index = candidate, found
            break
    if bridge is None:
        raise RuntimeError("Deterministic bridge search did not meet the target chain")

    expandable_blocks = bridge_index - 1
    prefix = expand_to(stages, expandable_blocks, manual=manual)
    forged = prefix + bridge + original[bridge_index * BLOCK_SIZE :]
    digest_message = toy.digest_manual if manual else toy.digest
    digest = digest_message(original)
    if (
        forged == original
        or len(forged) != len(original)
        or digest_message(forged) != digest
    ):
        raise RuntimeError("Second preimage failed final verification")
    return SecondPreimage(
        original, forged, digest, bridge_index, expandable_blocks, calls
    )


@cache
def solve(levels: int = 8) -> SecondPreimage:
    return _solve(levels, manual=False)


@cache
def solve_manual(levels: int = 8) -> SecondPreimage:
    return _solve(levels, manual=True)


def challenge53() -> bool:
    result = solve()
    manual = solve_manual()
    toy = ToyHash(2)
    return (
        result == manual
        and result.original != result.forged
        and len(result.original) == len(result.forged)
        and toy.digest(result.original) == toy.digest(result.forged) == result.digest
    )


def main() -> None:
    result = solve()
    print(f"Bridge reached target state after block {result.bridge_index}")
    print(f"Expandable prefix selected {result.expandable_blocks} blocks")
    print("Equal-length second preimage verified: " + result.digest.hex())


if __name__ == "__main__":
    main()
