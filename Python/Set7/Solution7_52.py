"""Joux multicollisions and a collision in a cascaded toy hash."""

from dataclasses import dataclass
from functools import cache

from Python.Set7.toy_hash import (
    ToyHash,
    materialize_multicollision,
    materialize_multicollision_manual,
    same_state_collision,
    same_state_collision_manual,
    state_index_manual,
)


@dataclass(frozen=True)
class MulticollisionResult:
    count: int
    common_f: bytes
    combined_left: bytes
    combined_right: bytes
    levels: int
    compression_calls: int


def build_multicollision(
    toy: ToyHash, levels: int, *, manual: bool = False
) -> tuple[list[tuple[bytes, bytes]], bytes, int]:
    if not 1 <= levels <= 20:
        raise ValueError("Use 1..20 collision levels")
    state = toy.initial
    if state is None:
        raise RuntimeError("Toy hash initial state is unavailable")
    pairs: list[tuple[bytes, bytes]] = []
    calls = 0
    for level in range(levels):
        collision = same_state_collision_manual if manual else same_state_collision
        left, right, state, work = collision(toy, state, domain=level)
        pairs.append((left, right))
        calls += work
    return pairs, state, calls


def _solve(*, manual: bool) -> MulticollisionResult:
    f, g = ToyHash(1), ToyHash(2)
    pairs: list[tuple[bytes, bytes]] = []
    state = f.initial
    if state is None:
        raise RuntimeError("Toy hash initial state is unavailable")
    calls = 0
    combined: tuple[bytes, bytes] | None = None
    # At 17 levels there are 2^17 messages but only 2^16 g digests, so
    # termination is unconditional even if the expected birthday hit is late.
    for level in range(17):
        collision = same_state_collision_manual if manual else same_state_collision
        left, right, state, work = collision(f, state, domain=level)
        pairs.append((left, right))
        calls += work
        materialize = (materialize_multicollision_manual if manual
                       else materialize_multicollision)
        digest_message = g.digest_manual if manual else g.digest
        if manual:
            seen_manual: list[bytes | None] = [None] * (1 << 16)
            for message in materialize(pairs):
                digest = digest_message(message)
                index = state_index_manual(digest)
                prior = seen_manual[index]
                if prior is not None and prior != message:
                    combined = (prior, message)
                    break
                seen_manual[index] = message
        else:
            seen: dict[bytes, bytes] = {}
            for message in materialize(pairs):
                digest = digest_message(message)
                if digest in seen and seen[digest] != message:
                    combined = (seen[digest], message)
                    break
                seen[digest] = message
        if combined is not None:
            break
    if combined is None:
        raise RuntimeError("Pigeonhole bound for the cascaded collision failed")
    materialize = (materialize_multicollision_manual if manual
                   else materialize_multicollision)
    all_messages = materialize(pairs)
    digest_f = f.digest_manual if manual else f.digest
    digest_g = g.digest_manual if manual else g.digest
    f_digest = digest_f(all_messages[0])
    if any(digest_f(message) != f_digest for message in all_messages):
        raise RuntimeError("Constructed multicollision failed verification")
    if not (
        digest_f(combined[0]) == digest_f(combined[1])
        and digest_g(combined[0]) == digest_g(combined[1])
    ):
        raise RuntimeError("Constructed cascade collision failed verification")
    return MulticollisionResult(
        len(all_messages), f_digest, combined[0], combined[1], len(pairs), calls
    )


@cache
def solve() -> MulticollisionResult:
    return _solve(manual=False)


@cache
def solve_manual() -> MulticollisionResult:
    return _solve(manual=True)


def challenge52() -> bool:
    result = solve()
    f, g = ToyHash(1), ToyHash(2)
    manual = solve_manual()
    return (
        result == manual
        and result.count == 1 << result.levels
        and result.combined_left != result.combined_right
        and f.digest(result.combined_left) == f.digest(result.combined_right)
        and g.digest(result.combined_left) == g.digest(result.combined_right)
    )


def main() -> None:
    result = solve()
    print(f"Generated {result.count} f-collisions in {result.levels} levels")
    print("Combined f || g collision verified: true")
    print(
        f"Compression calls used to build f multicollisions: {result.compression_calls}"
    )


if __name__ == "__main__":
    main()
