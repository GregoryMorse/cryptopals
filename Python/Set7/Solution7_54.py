"""Kelsey-Kohno herding: commit first, connect the later result to a diamond."""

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
class Diamond:
    leaves: tuple[bytes, ...]
    root: bytes
    levels: tuple[dict[bytes, tuple[bytes, bytes]], ...]
    compression_calls: int


@dataclass(frozen=True)
class ManualDiamond:
    leaves: tuple[bytes, ...]
    root: bytes
    levels: tuple[list[tuple[bytes, bytes] | None], ...]
    compression_calls: int


@dataclass(frozen=True)
class Prediction:
    commitment: bytes
    revealed: bytes
    bridge: bytes
    leaf: bytes
    total_blocks: int
    compression_calls: int


def build_diamond(toy: ToyHash, depth: int) -> Diamond:
    if not 1 <= depth <= 10 or (1 << depth) > (1 << (8 * toy.state_bytes)):
        raise ValueError("Diamond depth is out of range")
    leaves = tuple(
        index.to_bytes(toy.state_bytes, "big") for index in range(1 << depth)
    )
    current = list(leaves)
    levels: list[dict[bytes, tuple[bytes, bytes]]] = []
    calls = 0
    for level in range(depth):
        edges: dict[bytes, tuple[bytes, bytes]] = {}
        parents: list[bytes] = []
        for pair in range(0, len(current), 2):
            left_block, right_block, parent, work = cross_state_collision(
                toy, current[pair], current[pair + 1], domain=0x20 + level
            )
            if parent in parents:
                raise RuntimeError("Diamond construction produced a duplicate parent")
            edges[current[pair]] = (left_block, parent)
            edges[current[pair + 1]] = (right_block, parent)
            parents.append(parent)
            calls += work
        levels.append(edges)
        current = parents
    return Diamond(leaves, current[0], tuple(levels), calls)


def build_diamond_manual(toy: ToyHash, depth: int) -> ManualDiamond:
    if not 1 <= depth <= 10 or (1 << depth) > (1 << (8 * toy.state_bytes)):
        raise ValueError("Diamond depth is out of range")
    if toy.state_bytes > 2:
        raise ValueError("Manual diamond supports at most 16 state bits")
    leaves_list: list[bytes] = []
    for index in range(1 << depth):
        state = bytearray(toy.state_bytes)
        value = index
        for offset in range(toy.state_bytes - 1, -1, -1):
            state[offset] = value & 255
            value >>= 8
        leaves_list.append(bytes(state))
    leaves = tuple(leaves_list)
    current = list(leaves)
    levels: list[list[tuple[bytes, bytes] | None]] = []
    calls = 0
    for level in range(depth):
        edges: list[tuple[bytes, bytes] | None] = [None] * (1 << (8 * toy.state_bytes))
        parents: list[bytes] = []
        parent_seen = [False] * len(edges)
        for pair in range(0, len(current), 2):
            left_block, right_block, parent, work = cross_state_collision_manual(
                toy, current[pair], current[pair + 1], domain=0x20 + level
            )
            index = state_index_manual(parent)
            if parent_seen[index]:
                raise RuntimeError("Diamond construction produced a duplicate parent")
            parent_seen[index] = True
            edges[state_index_manual(current[pair])] = (left_block, parent)
            edges[state_index_manual(current[pair + 1])] = (right_block, parent)
            parents.append(parent)
            calls += work
        levels.append(edges)
        current = parents
    return ManualDiamond(leaves, current[0], tuple(levels), calls)


def _fixed_prefix(block_count: int) -> bytes:
    lines = [
        f"game {index:04d}: {index % 9}-{(index + 1) % 9}\n" for index in range(10_000)
    ]
    body = "".join(lines).encode("ascii")
    length = block_count * BLOCK_SIZE
    if len(body) < length:
        body += b" " * (length - len(body))
    return body[:length]


def _fixed_prefix_manual(block_count: int) -> bytes:
    needed = block_count * BLOCK_SIZE
    body = bytearray()
    for index in range(10_000):
        line = f"game {index:04d}: {index % 9}-{(index + 1) % 9}\n"
        for character in line:
            if len(body) >= needed:
                break
            body.append(ord(character))
        if len(body) >= needed:
            break
    while len(body) < needed:
        body.append(32)
    return bytes(body)


@cache
def solve(depth: int = 8, prefix_blocks: int = 32) -> Prediction:
    toy = ToyHash(2)
    diamond = build_diamond(toy, depth)
    total_blocks = prefix_blocks + 1 + depth
    commitment = toy.state(toy.padding(total_blocks * BLOCK_SIZE), diamond.root)

    prefix = _fixed_prefix(prefix_blocks)
    prefix_state = toy.state(prefix)
    leaf_set = set(diamond.leaves)
    bridge = leaf = None
    calls = diamond.compression_calls
    for value in range((1 << (8 * toy.state_bytes)) + 1):
        candidate = counter_block(value, domain=0x50)
        output = toy.compress(prefix_state, candidate)
        calls += 1
        if output in leaf_set:
            bridge, leaf = candidate, output
            break
    if bridge is None or leaf is None:
        raise RuntimeError("Deterministic herding bridge did not reach the diamond")

    path = []
    state = leaf
    for edges in diamond.levels:
        block, state = edges[state]
        path.append(block)
    if state != diamond.root:
        raise RuntimeError("Diamond path did not reach its root")
    revealed = prefix + bridge + b"".join(path)
    if len(revealed) != total_blocks * BLOCK_SIZE or toy.digest(revealed) != commitment:
        raise RuntimeError("Revealed prediction does not match the commitment")
    return Prediction(commitment, revealed, bridge, leaf, total_blocks, calls)


@cache
def solve_manual(depth: int = 8, prefix_blocks: int = 32) -> Prediction:
    toy = ToyHash(2)
    diamond = build_diamond_manual(toy, depth)
    total_blocks = prefix_blocks + 1 + depth
    commitment = toy.state_manual(
        toy.padding_manual(total_blocks * BLOCK_SIZE), diamond.root
    )
    prefix = _fixed_prefix_manual(prefix_blocks)
    prefix_state = toy.state_manual(prefix)
    leaves: list[bytes | None] = [None] * (1 << 16)
    for candidate_leaf in diamond.leaves:
        leaves[state_index_manual(candidate_leaf)] = candidate_leaf
    bridge = leaf = None
    calls = diamond.compression_calls
    for value in range((1 << (8 * toy.state_bytes)) + 1):
        candidate = counter_block_manual(value, domain=0x50)
        output = toy.compress_manual(prefix_state, candidate)
        calls += 1
        found = leaves[state_index_manual(output)]
        if found is not None:
            bridge, leaf = candidate, found
            break
    if bridge is None or leaf is None:
        raise RuntimeError("Deterministic herding bridge did not reach the diamond")

    path = bytearray()
    state = leaf
    for edges in diamond.levels:
        edge = edges[state_index_manual(state)]
        if edge is None:
            raise RuntimeError("Diamond edge is missing")
        block, state = edge
        path.extend(block)
    if state != diamond.root:
        raise RuntimeError("Diamond path did not reach its root")
    revealed = prefix + bridge + bytes(path)
    if (
        len(revealed) != total_blocks * BLOCK_SIZE
        or toy.digest_manual(revealed) != commitment
    ):
        raise RuntimeError("Revealed prediction does not match the commitment")
    return Prediction(commitment, revealed, bridge, leaf, total_blocks, calls)


def challenge54() -> bool:
    result = solve()
    manual = solve_manual()
    return result == manual and ToyHash(2).digest(result.revealed) == result.commitment


def main() -> None:
    result = solve()
    print("Published commitment: " + result.commitment.hex())
    print(f"Revealed prediction length: {result.total_blocks} blocks")
    print("Diamond leaf reached: " + result.leaf.hex())


if __name__ == "__main__":
    main()
