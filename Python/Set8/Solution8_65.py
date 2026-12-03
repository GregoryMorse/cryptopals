"""Challenge 65: affine length-extension improvement to Challenge 64."""

from dataclasses import dataclass

from Python.Set8.binary_matrix import (
    apply_rows,
    certify_homogeneous_basis,
    dot,
    dot_manual,
    nullspace,
    solve_affine,
)
from Python.Set8.gcm import (
    GcmPacket,
    authenticate,
    authentication_key,
    encrypt,
    length_block,
)
from Python.Set8.gf128 import block_to_field, multiply
from Python.Set8.Solution8_64 import (
    KEY,
    MESSAGE_BLOCKS,
    NONCE,
    TAG_BITS,
    VARIABLES,
    TruncatedTagOracle,
    _apply_tweak,
    _dependency_system,
    _map_for_tweak,
    recover_authentication_key,
    variable_maps,
)


def multiplication_map(coefficient: int) -> tuple[int, ...]:
    columns = tuple(multiply(coefficient, 1 << bit) for bit in range(128))
    rows = [0] * 128
    for column, value in enumerate(columns):
        bits = value
        while bits:
            low = bits & -bits
            rows[low.bit_length() - 1] |= 1 << column
            bits ^= low
    return tuple(rows)


@dataclass(frozen=True)
class LengthExtensionAttempt:
    tweak: int
    homogeneous_rank: int
    affine_rank: int
    forced_rows: int
    accepted: bool
    packet: GcmPacket


class LengthExtensionVictim:
    """Issue one public packet and answer only authentication queries."""

    def __init__(self, key: bytes = KEY, *, manual_cache: bool = False) -> None:
        self.__key = bytes(key)
        self.queries = 0
        self.baseline = encrypt(
            self.__key, NONCE, bytes(16 * MESSAGE_BLOCKS - 8), tag_bits=TAG_BITS
        )
        self.full_baseline = encrypt(
            self.__key, NONCE, bytes(16 * MESSAGE_BLOCKS), tag_bits=TAG_BITS
        )
        self.__full_oracle = TruncatedTagOracle(
            self.__key, self.full_baseline, manual_cache=manual_cache
        )

    def accepts(self, packet: GcmPacket) -> bool:
        self.queries += 1
        return authenticate(self.__key, packet)

    def accepts_tweak(self, tweak: int) -> bool:
        """Authenticate a full-packet delta without revealing the secret key."""
        self.queries += 1
        return self.__full_oracle.accepts_tweak(tweak)


def attempt_length_extension(
    victim: LengthExtensionVictim | None = None,
) -> LengthExtensionAttempt:
    """Solve T*d=t for a 2^17-block ciphertext whose last block is half full."""
    oracle = victim if victim is not None else LengthExtensionVictim()
    original_bytes = 16 * MESSAGE_BLOCKS - 8
    extended_bytes = 16 * MESSAGE_BLOCKS
    old_length = length_block(0, original_bytes, manual=True)
    new_length = length_block(0, extended_bytes, manual=True)
    length_delta = block_to_field(old_length) ^ block_to_field(new_length)
    fixed_map = multiplication_map(length_delta)  # Δlength * H

    maps = variable_maps()
    candidates = nullspace([], 128)
    forced = len(maps) // len(candidates)  # 17, one more than homogeneous
    equations = _dependency_system(maps, candidates, forced)
    targets = []
    for row in range(forced):
        for candidate in candidates:
            target = dot(fixed_map[row], candidate)
            if target != dot_manual(fixed_map[row], candidate, 128):
                raise ArithmeticError("bit-count and manual dot products disagreed")
            targets.append(target)
    homogeneous = solve_affine(
        equations, [0] * len(equations), VARIABLES, certify_rows=True
    )
    certify_homogeneous_basis(
        equations,
        homogeneous.nullspace,
        VARIABLES,
        homogeneous.rank,
        homogeneous.free_columns,
        homogeneous.pivot_columns,
        homogeneous.pivot_rows,
        homogeneous.row_provenance,
    )
    if homogeneous.rank != VARIABLES:
        raise ArithmeticError("length-extension equations are not uniquely solvable")
    affine = solve_affine(equations, targets, VARIABLES)
    if affine.rank != VARIABLES or affine.nullspace:
        raise ArithmeticError("affine length-extension solution is not unique")
    for equation, target in zip(equations, targets, strict=True):
        if (
            dot(equation, affine.particular) != target
            or dot_manual(equation, affine.particular, VARIABLES) != target
        ):
            raise ArithmeticError("affine solution failed its packed equations")
    difference = tuple(
        left ^ right
        for left, right in zip(
            _map_for_tweak(maps, affine.particular), fixed_map, strict=True
        )
    )
    if any(difference[:forced]):
        raise ArithmeticError("affine solution did not cancel the length delta")

    baseline = oracle.baseline
    if len(baseline.ciphertext) != original_bytes or baseline.aad:
        raise ValueError("victim packet has the wrong length or associated data")
    extended_ciphertext = _apply_tweak(
        baseline.ciphertext + bytes(8), affine.particular
    )
    packet = GcmPacket(baseline.nonce, extended_ciphertext, baseline.aad, baseline.tag)
    accepted = oracle.accepts(packet)
    return LengthExtensionAttempt(
        affine.particular,
        homogeneous.rank,
        affine.rank,
        forced,
        accepted,
        packet,
    )


def audit_length_extension(attempt: LengthExtensionAttempt, key: bytes) -> bool:
    """Independently compare the oracle answer with the GHASH model."""
    old_length = length_block(0, 16 * MESSAGE_BLOCKS - 8, manual=True)
    new_length = length_block(0, 16 * MESSAGE_BLOCKS, manual=True)
    fixed_map = multiplication_map(
        block_to_field(old_length) ^ block_to_field(new_length)
    )
    actual = authentication_key(key)
    if any(
        dot(row, actual) != dot_manual(row, actual, 128)
        for row in fixed_map[: attempt.forced_rows]
    ):
        return False
    difference = tuple(
        left ^ right
        for left, right in zip(
            _map_for_tweak(variable_maps(), attempt.tweak), fixed_map, strict=True
        )
    )
    return attempt.accepted == (
        apply_rows(difference[:TAG_BITS], actual) == 0
    ) and attempt.accepted == authenticate(key, attempt.packet)


@dataclass(frozen=True)
class ImprovedRecoveryResult:
    affine_attempt: LengthExtensionAttempt
    recovered: int
    used_fallback: bool  # Whether the accepted packet came from Challenge 64.
    accepted_packet: GcmPacket
    fallback_queries: int


def solve(victim: LengthExtensionVictim | None = None) -> ImprovedRecoveryResult:
    oracle = victim if victim is not None else LengthExtensionVictim()
    attempt = attempt_length_extension(oracle)
    # One accepted affine packet is a forgery, but does not determine H.
    # Recover H against the same victim's full-length public packet.
    recovered, _, fallback_queries, last_tweak, _ = recover_authentication_key(
        oracle.accepts_tweak
    )
    baseline = oracle.full_baseline
    forged = GcmPacket(
        baseline.nonce,
        _apply_tweak(baseline.ciphertext, last_tweak),
        baseline.aad,
        baseline.tag,
    )
    if forged.ciphertext == baseline.ciphertext or not oracle.accepts(forged):
        raise ArithmeticError("fallback did not forge a packet for this victim")
    if attempt.accepted:
        return ImprovedRecoveryResult(
            attempt, recovered, False, attempt.packet, fallback_queries
        )
    return ImprovedRecoveryResult(attempt, recovered, True, forged, fallback_queries)


def challenge65() -> bool:
    victim = LengthExtensionVictim()
    result = solve(victim)
    attempt = result.affine_attempt
    return (
        attempt.forced_rows == 17
        and attempt.homogeneous_rank == VARIABLES
        and attempt.affine_rank == VARIABLES
        and attempt.tweak != 0
        and result.used_fallback == (not attempt.accepted)
        and len(attempt.packet.ciphertext) == 16 * MESSAGE_BLOCKS
        and result.recovered == authentication_key(KEY)
        and victim.queries == result.fallback_queries + 2
        and audit_length_extension(attempt, KEY)
        and authenticate(KEY, result.accepted_packet)
    )


def main() -> None:
    result = solve()
    attempt = result.affine_attempt
    print(f"Affine T*d=t rows forced: {attempt.forced_rows}")
    print(f"Unique length-extension tweak accepted: {attempt.accepted}")
    print(f"Challenge 64 fallback forgery used: {result.used_fallback}")
    print(f"Recovered GCM authentication key: {result.recovered:032x}")


if __name__ == "__main__":
    main()
