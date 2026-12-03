"""Challenge 64: recover GCM H through a 32-bit truncated tag.

The 2^17-block message exposes seventeen ciphertext coefficients of the form
H^(2^i).  Their differences are linear maps on H.  Matrices are represented as
128 packed row integers, while the dependency system T uses one packed integer
per equation; the full official dimensions therefore stay comfortably small.
"""

from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache, partial
from hashlib import sha256

from Python.Set8.binary_matrix import (
    apply_rows,
    certify_homogeneous_basis,
    dot,
    independent_rows,
    nullspace,
    solve_affine,
)
from Python.Set8.gcm import GcmPacket, authenticate, authentication_key, encrypt
from Python.Set8.gf128 import field_to_block, multiply

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
NONCE = bytes.fromhex("51753c6580c2726f20718414")
MESSAGE_BLOCKS = 1 << 17
POWER_INDICES = tuple(range(1, 18))
VARIABLES = len(POWER_INDICES) * 128
TAG_BITS = 32


def _columns_to_rows(columns: tuple[int, ...]) -> tuple[int, ...]:
    rows = [0] * 128
    for column, value in enumerate(columns):
        bits = value
        while bits:
            low = bits & -bits
            rows[low.bit_length() - 1] |= 1 << column
            bits ^= low
    return tuple(rows)


@lru_cache(maxsize=1)
def variable_maps() -> tuple[tuple[int, ...], ...]:
    """Linear maps h -> e_j * h^(2^i), one per editable ciphertext bit."""
    frobenius_columns = tuple(1 << bit for bit in range(128))
    maps: list[tuple[int, ...]] = []
    for _power_index in POWER_INDICES:
        frobenius_columns = tuple(multiply(value, value) for value in frobenius_columns)
        for delta_bit in range(128):
            delta = 1 << delta_bit
            maps.append(
                _columns_to_rows(
                    tuple(multiply(delta, value) for value in frobenius_columns)
                )
            )
    return tuple(maps)


def forced_matrix_sha256(forced_rows: int = 17) -> str:
    """Fingerprint every source-packed row in the square forced system."""
    if not 0 <= forced_rows <= 128:
        raise ValueError("forced row count must be between zero and 128")
    digest = sha256()
    for mapping in variable_maps():
        for row in mapping[:forced_rows]:
            digest.update(row.to_bytes(16, "little"))
    return digest.hexdigest()


def _xor_selected(values: tuple[int, ...], selector: int) -> int:
    result = 0
    while selector:
        low = selector & -selector
        result ^= values[low.bit_length() - 1]
        selector ^= low
    return result


def _map_for_tweak(maps: tuple[tuple[int, ...], ...], tweak: int) -> tuple[int, ...]:
    rows = [0] * 128
    while tweak:
        low = tweak & -tweak
        selected = maps[low.bit_length() - 1]
        rows = [left ^ right for left, right in zip(rows, selected, strict=True)]
        tweak ^= low
    return tuple(rows)


def _improves_rank(
    tweak: int,
    *,
    maps: tuple[tuple[int, ...], ...],
    knowledge: tuple[int, ...],
    forced: int,
    old_rank: int,
) -> bool:
    difference = _map_for_tweak(maps, tweak)
    return (
        len(independent_rows([*knowledge, *difference[forced:TAG_BITS]], 128))
        > old_rank
    )


def _dependency_system(
    maps: tuple[tuple[int, ...], ...],
    candidates: tuple[int, ...],
    forced_rows: int,
) -> list[int]:
    equations: list[int] = []
    for output_bit in range(forced_rows):
        map_rows = tuple(item[output_bit] for item in maps)
        for candidate in candidates:
            equation = 0
            for variable, row in enumerate(map_rows):
                equation |= dot(row, candidate) << variable
            equations.append(equation)
    return equations


def _progress_window(
    homogeneous_basis: tuple[int, ...],
    *,
    maps: tuple[tuple[int, ...], ...],
    candidates: tuple[int, ...],
    forced: int,
) -> tuple[int, ...]:
    """Choose r+1 tweaks with independent effects on the unknown-key space.

    The oracle exposes only r remaining tag bits. On this selected subspace,
    no nonzero tweak has zero rank effect, so rank-nullity guarantees that
    at least one accepted nonzero tweak advances the key equations.
    """
    remaining = TAG_BITS - forced
    width = remaining + 1
    if len(homogeneous_basis) < width:
        raise ArithmeticError("dependency space is too small for progress")
    variable_effects: list[int] = []
    for mapping in maps:
        signature = 0
        for row in range(forced, TAG_BITS):
            for candidate_index, candidate in enumerate(candidates):
                signature |= dot(mapping[row], candidate) << (
                    (row - forced) * len(candidates) + candidate_index
                )
        variable_effects.append(signature)
    effects = tuple(variable_effects)
    pivots: dict[int, int] = {}
    selected: list[int] = []
    for tweak in homogeneous_basis:
        signature = _xor_selected(effects, tweak)
        while signature:
            pivot = signature.bit_length() - 1
            if pivot not in pivots:
                pivots[pivot] = signature
                selected.append(tweak)
                break
            signature ^= pivots[pivot]
        if len(selected) == width:
            return tuple(selected)
    equations = _dependency_system(maps, candidates, TAG_BITS)
    residual_rows = equations[forced * len(candidates) :]
    signatures = []
    for tweak in homogeneous_basis:
        signature = 0
        for position, row in enumerate(residual_rows):
            signature |= dot(row, tweak) << position
        signatures.append(signature)
    return _explicit_span_window(homogeneous_basis, tuple(signatures), width)


def _explicit_span_window(
    homogeneous_basis: tuple[int, ...], signatures: tuple[int, ...], width: int
) -> tuple[int, ...]:
    """Reference fallback over independently computed packed-row signatures."""
    if len(homogeneous_basis) != len(signatures):
        raise ValueError("every basis tweak needs one residual-row signature")
    span = {0}
    selected: list[int] = []
    for tweak, signature in zip(homogeneous_basis, signatures, strict=True):
        if signature in span:
            continue
        selected.append(tweak)
        if len(selected) == width:
            return tuple(selected)
        span.update(previous ^ signature for previous in tuple(span))
    raise ArithmeticError("remaining tag bits exceed independent rank effects")


def _explicit_span_window_manual(
    homogeneous_basis: tuple[int, ...], signatures: tuple[int, ...], width: int
) -> tuple[int, ...]:
    """List-only reference selector with the same XOR span as the fast set route."""
    if len(homogeneous_basis) != len(signatures):
        raise ValueError("every basis tweak needs one residual-row signature")
    span = [0]
    selected: list[int] = []
    for tweak, signature in zip(homogeneous_basis, signatures, strict=True):
        if signature in span:
            continue
        selected.append(tweak)
        if len(selected) == width:
            return tuple(selected)
        previous = tuple(span)
        span.extend(value ^ signature for value in previous)
    raise ArithmeticError("remaining tag bits exceed independent rank effects")


def _certify_progress_window(
    window: tuple[int, ...],
    equations: list[int],
    maps: tuple[tuple[int, ...], ...],
    candidates: tuple[int, ...],
    forced: int,
) -> None:
    """Check the algebraic premises before spending authentication queries."""
    remaining = TAG_BITS - forced
    width = remaining + 1
    if len(window) != width or any(not 0 < tweak < 1 << VARIABLES for tweak in window):
        raise ArithmeticError("progress window has invalid size or tweak")
    if any(dot(equation, tweak) for tweak in window for equation in equations):
        raise ArithmeticError("progress window violates a forced tag equation")
    signatures: list[int] = []
    for tweak in window:
        effect = _map_for_tweak(maps, tweak)
        signature = 0
        for row in range(forced, TAG_BITS):
            for candidate_index, candidate in enumerate(candidates):
                signature |= dot(effect[row], candidate) << (
                    (row - forced) * len(candidates) + candidate_index
                )
        signatures.append(signature)
    residual_rows = _dependency_system(maps, candidates, TAG_BITS)[
        forced * len(candidates) :
    ]
    for tweak, signature in zip(window, signatures, strict=True):
        row_signature = 0
        for position, row in enumerate(residual_rows):
            row_signature |= dot(row, tweak) << position
        if row_signature != signature:
            raise ArithmeticError("progress signature disagrees with source rows")
    if len(independent_rows(signatures, remaining * len(candidates))) != width:
        raise ArithmeticError("progress window lacks independent public effects")


def _select_progress_window(
    maps: tuple[tuple[int, ...], ...],
    candidates: tuple[int, ...],
    preferred_forced: int,
) -> tuple[int, tuple[int, ...]]:
    """Use the fast forced prefix, then the bounded 16-bit proof route."""
    for forced in dict.fromkeys((preferred_forced, 16)):
        equations = _dependency_system(maps, candidates, forced)
        space = solve_affine(
            equations, [0] * len(equations), VARIABLES, certify_rows=True
        )
        certify_homogeneous_basis(
            equations,
            space.nullspace,
            VARIABLES,
            space.rank,
            space.free_columns,
            space.pivot_columns,
            space.pivot_rows,
            space.row_provenance,
        )
        try:
            window = _progress_window(
                space.nullspace, maps=maps, candidates=candidates, forced=forced
            )
            _certify_progress_window(window, equations, maps, candidates, forced)
            return forced, window
        except ArithmeticError:
            if forced == 16:
                raise
    raise AssertionError("the fallback window was not attempted")


def _accepted_tweak(
    homogeneous_basis: tuple[int, ...],
    accepts: Callable[[int], bool],
    remaining_tag_bits: int,
    improves_rank: Callable[[int], bool] | None = None,
) -> tuple[int, int]:
    """Search diverse (r+1)-dimensional spaces against an r-bit tag.

    Each window contains an accepted nonzero choice by rank-nullity. A chosen
    forgery must also add an independent key equation. Gray-code order changes
    one basis vector per query, and strided windows cover the full basis.
    """
    width = remaining_tag_bits + 1
    if len(homogeneous_basis) < width:
        raise ArithmeticError("dependency space is too small for guaranteed search")
    step = max(1, len(homogeneous_basis) // width)
    queries = 0
    starts = 1 if len(homogeneous_basis) == width else len(homogeneous_basis)
    for start in range(starts):
        tweak = 0
        for selection in range(1, 1 << width):
            bit = (selection & -selection).bit_length() - 1
            tweak ^= homogeneous_basis[(start + bit * step) % len(homogeneous_basis)]
            queries += 1
            if accepts(tweak) and (improves_rank is None or improves_rank(tweak)):
                return tweak, queries
    raise ArithmeticError("accepted tweaks did not advance key rank")


def _trailing_zero_index_manual(positive: int) -> int:
    """Manual route for the bit index toggled by a Gray-code successor."""
    if positive <= 0:
        raise ValueError("selection must be positive")
    index = 0
    while positive & 1 == 0:
        positive >>= 1
        index += 1
    return index


def _apply_tweak(ciphertext: bytes, tweak: int) -> bytes:
    output = bytearray(ciphertext)
    for group, power_index in enumerate(POWER_INDICES):
        delta = (tweak >> (group * 128)) & ((1 << 128) - 1)
        if not delta:
            continue
        block_index = MESSAGE_BLOCKS + 1 - (1 << power_index)
        encoded = field_to_block(delta)
        offset = block_index * 16
        for index, value in enumerate(encoded):
            output[offset + index] ^= value
    return bytes(output)


def _disambiguate_zero_key(
    accepts: Callable[[int], bool],
    maps: tuple[tuple[int, ...], ...],
    candidate: int,
) -> tuple[int, int]:
    """One public-effect probe distinguishes H=0 from the rank-127 candidate."""
    if candidate == 0:
        raise ValueError("the remaining nullspace direction must be nonzero")
    # GCM64ProbeExistence proves the first 128 source columns suffice.
    for variable, mapping in enumerate(maps[:128]):
        if any(dot(mapping[row], candidate) for row in range(TAG_BITS)):
            return (0 if accepts(1 << variable) else candidate), 1
    raise ArithmeticError("no editable bit distinguishes zero from the candidate")


def _resolve_final_key(
    knowledge: list[int],
    maps: tuple[tuple[int, ...], ...],
    accepts: Callable[[int], bool],
) -> tuple[int, int]:
    """A full-rank homogeneous system certifies H=0 without a final query."""
    basis = nullspace(list(independent_rows(knowledge, 128)), 128)
    if not basis:
        return 0, 0
    if len(basis) == 1:
        return _disambiguate_zero_key(accepts, maps, basis[0])
    raise ArithmeticError("fewer than 127 independent key equations")


@dataclass(frozen=True)
class TruncatedRecoveryResult:
    recovered: int
    actual: int
    rounds: int
    oracle_queries: int
    final_rank: int
    source_packet: GcmPacket
    forged_packet: GcmPacket


class TruncatedTagOracle:
    """Victim-only cached GHASH evaluation for differences of one valid packet.

    The unchanged 2 MB prefix cancels. Only the victim computes the secret
    linear effects; the attack sees a Boolean authentication response.
    ``authenticate`` below independently checks the final actual ciphertext.
    """

    def __init__(self, key: bytes, packet: GcmPacket, *, manual_cache: bool = False):
        if (
            len(packet.ciphertext) != 16 * MESSAGE_BLOCKS
            or len(packet.tag) * 8 != TAG_BITS
        ):
            raise ValueError("baseline needs 2^17 full blocks and a 32-bit tag")
        if not authenticate(key, packet):
            raise ValueError("baseline packet must authenticate")
        self.packet = packet
        self.__key = bytes(key)
        h = authentication_key(key)
        self.__effects = tuple(apply_rows(item, h) for item in variable_maps())
        self.__previous_tweak = 0
        self.__previous_effect = 0
        self.__delta_effects: dict[int, int] = {}
        self.__linear_delta_effects: list[tuple[int, int]] = []
        self.__manual_cache = manual_cache
        self.queries = 0

    def accepts_tweak(self, tweak: int) -> bool:
        if not 0 < tweak < 1 << VARIABLES:
            raise ValueError("tweak must be a nonzero editable-bit vector")
        self.queries += 1
        # The secret effect is linear: E(t) = E(previous) ^ E(t ^ previous).
        # Gray-code queries repeat few deltas, so cache only those effects.
        delta = tweak ^ self.__previous_tweak
        delta_effect = None
        if self.__manual_cache:
            for cached_delta, cached_effect in self.__linear_delta_effects:
                if cached_delta == delta:
                    delta_effect = cached_effect
                    break
        else:
            delta_effect = self.__delta_effects.get(delta)
        if delta_effect is None:
            delta_effect = _xor_selected(self.__effects, delta)
            if self.__manual_cache:
                if len(self.__linear_delta_effects) >= 256:
                    self.__linear_delta_effects.clear()
                self.__linear_delta_effects.append((delta, delta_effect))
            else:
                if len(self.__delta_effects) >= 256:
                    self.__delta_effects.clear()
                self.__delta_effects[delta] = delta_effect
        effect = self.__previous_effect ^ delta_effect
        self.__previous_tweak = tweak
        self.__previous_effect = effect
        return effect & ((1 << TAG_BITS) - 1) == 0

    def authenticate(self, packet: GcmPacket) -> bool:
        return authenticate(self.__key, packet)


def recover_authentication_key(
    accepts: Callable[[int], bool],
) -> tuple[int, int, int, int, int]:
    """Attacker: recover H using public matrices and Boolean responses only."""
    maps = variable_maps()
    knowledge: list[int] = []
    queries = 0
    last_tweak = 0
    rounds = 0
    while len(independent_rows(knowledge, 128)) < 127:
        knowledge = list(independent_rows(knowledge, 128))
        old_rank = len(knowledge)
        candidate_basis = nullspace(knowledge, 128)
        preferred_forced = min(TAG_BITS - 1, VARIABLES // len(candidate_basis) - 1)
        forced, progress_window = _select_progress_window(
            maps, candidate_basis, preferred_forced
        )
        last_tweak, used = _accepted_tweak(
            progress_window,
            accepts,
            TAG_BITS - forced,
            partial(
                _improves_rank,
                maps=maps,
                knowledge=tuple(knowledge),
                forced=forced,
                old_rank=old_rank,
            ),
        )
        if used > (1 << 17) - 1:
            raise ArithmeticError("progress window exceeded its certified query cap")
        queries += used
        difference_map = _map_for_tweak(maps, last_tweak)
        if any(
            dot(difference_map[row], candidate)
            for row in range(forced)
            for candidate in candidate_basis
        ):
            raise ArithmeticError("dependency solution did not zero forced rows")
        knowledge.extend(difference_map[forced:TAG_BITS])
        rounds += 1
        new_rank = len(independent_rows(knowledge, 128))
        if new_rank <= old_rank:
            raise ArithmeticError("accepted tweak did not advance key rank")
    recovered, probe_queries = _resolve_final_key(knowledge, maps, accepts)
    queries += probe_queries
    if queries > 16_646_018:
        raise ArithmeticError("recovery exceeded its certified query cap")
    return recovered, rounds, queries, last_tweak, len(independent_rows(knowledge, 128))


@lru_cache(maxsize=1)
def solve() -> TruncatedRecoveryResult:
    baseline = encrypt(KEY, NONCE, bytes(16 * MESSAGE_BLOCKS), tag_bits=TAG_BITS)
    oracle = TruncatedTagOracle(KEY, baseline)
    recovered, rounds, queries, last_tweak, final_rank = recover_authentication_key(
        oracle.accepts_tweak
    )
    if oracle.queries != queries:
        raise ArithmeticError("recorded query count disagreed with the victim oracle")
    forged = GcmPacket(
        NONCE,
        _apply_tweak(baseline.ciphertext, last_tweak),
        b"",
        baseline.tag,
    )
    if not oracle.authenticate(forged):
        raise ArithmeticError("recovered constraints did not produce a real forgery")
    if forged.ciphertext == baseline.ciphertext:
        raise ArithmeticError("the accepted packet merely replayed the baseline")
    return TruncatedRecoveryResult(
        recovered,
        authentication_key(KEY),
        rounds,
        queries,
        final_rank,
        baseline,
        forged,
    )


def challenge64() -> bool:
    result = solve()
    return (
        len(result.forged_packet.ciphertext) == 16 * MESSAGE_BLOCKS
        and result.source_packet.ciphertext != result.forged_packet.ciphertext
        and result.recovered == result.actual
        and 127 <= result.final_rank <= 128
        and authenticate(KEY, result.forged_packet)
    )


def main() -> None:
    result = solve()
    print(f"Recovered GCM authentication key: {result.recovered:032x}")
    print(
        f"Successful-forgery rounds: {result.rounds}; "
        f"oracle queries: {result.oracle_queries}"
    )
    print(
        "Full 2^17-block forged ciphertext accepted: "
        f"{authenticate(KEY, result.forged_packet)}"
    )


if __name__ == "__main__":
    main()
