"""Challenge 66: recover a scalar through a deterministic carry-fault oracle."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from hashlib import sha256
from secrets import randbits

from Python.Set5.sha256_manual import digest as sha256_manual
from Python.Set8.ec_bounded_log import add_manual, bounded_log, scale_manual
from Python.Set8.elliptic_curve import BASE_ORDER, BASE_POINT, FIELD, WEIERSTRASS, Point
from Python.Set8.protocol import encode_point

SECRET_BITS = 32
SECRET = 0xD3A5B79D
FAULT_DENOMINATOR = 64
MAX_CANDIDATE_X = 1 << 23
FULL_WIDTH_BITS = 125
TRIALS_PER_STAGE = 430_080
RAW_DRAWS_PER_TRIAL = 256
MANUAL_WEIERSTRASS = replace(WEIERSTRASS, manual=True)


def coefficient_trace(scalar: int, bits: int) -> tuple[tuple[int, int], ...]:
    if scalar.bit_length() != bits or scalar >> (bits - 1) != 1:
        raise ValueError("scalar must have the stated fixed length and leading bit")
    accumulator = 1
    trace = []
    for index in reversed(range(bits - 1)):
        trace.append((accumulator, accumulator))
        accumulator *= 2
        if scalar >> index & 1:
            trace.append((accumulator, 1))
            accumulator += 1
    return tuple(trace)


def deterministic_fault(left: Point, right: Point) -> bool:
    encoded = encode_point(left) + b"\0" + encode_point(right)
    sample = int.from_bytes(sha256(encoded).digest()[:8], "big")
    return sample % FAULT_DENOMINATOR == 0


def deterministic_fault_manual(left: Point, right: Point) -> bool:
    """The same predicate through the project's explicit FIPS 180-4 route."""
    encoded = encode_point(left) + b"\0" + encode_point(right)
    sample = int.from_bytes(sha256_manual(encoded)[:8], "big")
    return sample % FAULT_DENOMINATOR == 0


def encode_fault_pair_fixed(left: Point, right: Point) -> bytes:
    """The Lean-verified 66-byte point-pair framing for a full-width route."""

    def point_bytes(point: Point) -> bytes:
        if point is None:
            return bytes(33)
        x, y = point
        if not (0 <= x < 1 << 128 and 0 <= y < 1 << 128):
            raise ValueError("fault point coordinates must fit 128 bits")
        return b"\x04" + x.to_bytes(16, "big") + y.to_bytes(16, "big")

    return point_bytes(left) + point_bytes(right)


def deterministic_fault_fixed(left: Point, right: Point) -> bool:
    encoded = encode_fault_pair_fixed(left, right)
    sample = int.from_bytes(sha256(encoded).digest()[:8], "big")
    return sample % FAULT_DENOMINATOR == 0


def deterministic_fault_fixed_manual(left: Point, right: Point) -> bool:
    encoded = encode_fault_pair_fixed(left, right)
    sample = int.from_bytes(sha256_manual(encoded)[:8], "big")
    return sample % FAULT_DENOMINATOR == 0


class FaultOracle:
    """Victim-held scalar; the attacker sees only the bit width and response."""

    def __init__(
        self,
        secret: int,
        bits: int,
        fault: Callable[[Point, Point], bool] = deterministic_fault,
        *,
        manual_arithmetic: bool = False,
    ) -> None:
        if (
            bits < 2
            or secret.bit_length() != bits
            or secret >> (bits - 1) != 1
            or secret >= BASE_ORDER
        ):
            raise ValueError("secret must be a canonical fixed length base scalar")
        self.__secret = secret
        self.bits = bits
        self.queries = 0
        self.__fault = fault
        self.__curve = MANUAL_WEIERSTRASS if manual_arithmetic else WEIERSTRASS

    @property
    def fault_model(self) -> Callable[[Point, Point], bool]:
        return self.__fault

    def multiply(self, point: Point) -> bool:
        """Return False when the vulnerable scalar multiplication faults."""
        if point is None or not WEIERSTRASS.contains(point):
            raise ValueError("oracle requires a valid finite point")
        self.queries += 1
        accumulator = point
        for index in reversed(range(self.bits - 1)):
            if self.__fault(accumulator, accumulator):
                return False
            accumulator = self.__curve.add(accumulator, accumulator)
            if self.__secret >> index & 1:
                if self.__fault(accumulator, point):
                    return False
                accumulator = self.__curve.add(accumulator, point)
        return True


def _advance(
    point: Point,
    bits: tuple[int, ...],
    fault: Callable[[Point, Point], bool] = deterministic_fault,
    *,
    manual: bool = False,
) -> Point:
    curve = MANUAL_WEIERSTRASS if manual else WEIERSTRASS
    accumulator = point
    for bit in bits[1:]:
        if fault(accumulator, accumulator):
            raise ArithmeticError("known prefix already faults")
        accumulator = curve.add(accumulator, accumulator)
        if bit:
            if fault(accumulator, point):
                raise ArithmeticError("known prefix already faults")
            accumulator = curve.add(accumulator, point)
    return accumulator


def _discriminating_branch(
    point: Point,
    prefix: tuple[int, ...],
    fault: Callable[[Point, Point], bool] = deterministic_fault,
    *,
    manual: bool = False,
) -> int | None:
    """Return the branch whose next doubling faults, if exactly one does."""
    try:
        accumulator = _advance(point, prefix, fault, manual=manual)
    except ArithmeticError:
        return None
    if fault(accumulator, accumulator):
        return None
    curve = MANUAL_WEIERSTRASS if manual else WEIERSTRASS
    doubled = curve.add(accumulator, accumulator)
    if fault(doubled, point):
        return None
    branches = (doubled, curve.add(doubled, point))
    faults = tuple(fault(value, value) for value in branches)
    return faults.index(True) if faults.count(True) == 1 else None


@dataclass(frozen=True)
class FaultAttackResult:
    recovered: int
    oracle_queries: int
    candidate_points: int
    public: Point
    used_offline_fallback: bool = False


def _complete_suffix(
    prefix: tuple[int, ...], bits: int, public: Point, max_unknown_bits: int,
    *, manual: bool = False,
) -> int:
    """Finish a known MSB prefix by a deterministic bounded EC logarithm."""
    remaining = bits - len(prefix)
    if remaining > max_unknown_bits:
        raise RuntimeError("offline suffix exceeds the configured BSGS width")
    prefix_value = 0
    for bit in prefix:
        prefix_value = (prefix_value << 1) | bit
    fixed = prefix_value << remaining
    if fixed >= BASE_ORDER:
        raise RuntimeError("known prefix exceeds the canonical scalar range")
    upper = min((1 << remaining) - 1, BASE_ORDER - 1 - fixed)
    fixed_point = (
        scale_manual(BASE_POINT, fixed)
        if manual
        else WEIERSTRASS.scale(BASE_POINT, fixed)
    )
    target = (
        add_manual(public, WEIERSTRASS.negate(fixed_point))
        if manual
        else WEIERSTRASS.add(public, WEIERSTRASS.negate(fixed_point))
    )
    recovered = fixed + bounded_log(BASE_POINT, target, upper, manual=manual)
    recovered_point = (
        scale_manual(BASE_POINT, recovered)
        if manual
        else WEIERSTRASS.scale(BASE_POINT, recovered)
    )
    if recovered_point != public:
        raise ArithmeticError("offline completion failed its public-point check")
    return recovered


def recover(
    oracle: FaultOracle,
    public: Point,
    max_candidate_x: int = MAX_CANDIDATE_X,
    *,
    fault_model: Callable[[Point, Point], bool] = deterministic_fault,
    offline_fallback: bool = True,
    max_offline_unknown_bits: int = 32,
    offline_manual: bool = False,
) -> FaultAttackResult:
    if max_candidate_x < 2:
        raise ValueError("candidate limit must include x = 2")
    if public is None or not WEIERSTRASS.contains(public):
        raise ValueError("public point must be finite and on the curve")
    if max_offline_unknown_bits < 0:
        raise ValueError("offline width must be nonnegative")
    prefix = [1]
    candidates = 0
    x_values = iter(range(2, max_candidate_x + 1))
    # Every nonfinal bit is learned only from a *negative* (no-fault) result.
    # A positive result is discarded because a later operation may have faulted.
    while len(prefix) < oracle.bits - 1:
        for x in x_values:
            point = WEIERSTRASS.point_from_x(x % FIELD)
            if point is None:
                continue
            candidates += 1
            targeted = _discriminating_branch(point, tuple(prefix), fault_model)
            if targeted is None:
                continue
            if oracle.multiply(point):
                prefix.append(1 - targeted)
                break
        else:
            if offline_fallback:
                recovered = _complete_suffix(
                    tuple(prefix), oracle.bits, public, max_offline_unknown_bits,
                    manual=offline_manual,
                )
                return FaultAttackResult(
                    recovered, oracle.queries, candidates, public, True
                )
            raise RuntimeError(f"no discriminating point by x = {max_candidate_x}")
    prefix_value = 0
    for bit in prefix:
        prefix_value = (prefix_value << 1) | bit
    zero = prefix_value << 1
    one = zero | 1
    if WEIERSTRASS.scale(BASE_POINT, zero) == public:
        recovered = zero
    elif WEIERSTRASS.scale(BASE_POINT, one) == public:
        recovered = one
    else:
        raise RuntimeError("public key did not resolve the final scalar bit")
    return FaultAttackResult(recovered, oracle.queries, candidates, public)


def sample_nonzero_scalar(
    raw_draw: Callable[[int], int] = randbits,
    *,
    max_draws: int = RAW_DRAWS_PER_TRIAL,
) -> int:
    """Use bounded rejection sampling on independent 125-bit raw words.

    The probability certificate assumes each raw word is uniform, including
    at histories reached after earlier candidate and fault observations.
    """
    if max_draws < 1:
        raise ValueError("scalar sampler needs a positive draw cap")
    for _ in range(max_draws):
        raw = raw_draw(FULL_WIDTH_BITS)
        if not 0 <= raw < 1 << FULL_WIDTH_BITS:
            raise ValueError("raw scalar draw must be a 125-bit unsigned word")
        if raw < BASE_ORDER - 1:
            return raw + 1
    raise RuntimeError("bounded nonzero-scalar sampler exhausted")


def recover_with_scalar_candidates(
    oracle: FaultOracle,
    public: Point,
    *,
    raw_draw: Callable[[int], int] = randbits,
    trials_per_stage: int = TRIALS_PER_STAGE,
    manual: bool = False,
) -> FaultAttackResult:
    """Bound every stage; report exhaustion instead of an unbounded fallback."""
    if public is None or not WEIERSTRASS.contains(public):
        raise ValueError("public point must be finite and on the curve")
    if trials_per_stage < 1:
        raise ValueError("stage trial cap must be positive")
    prefix = [1]
    candidates = 0
    curve = MANUAL_WEIERSTRASS if manual else WEIERSTRASS
    while len(prefix) < oracle.bits - 1:
        for _ in range(trials_per_stage):
            scalar = sample_nonzero_scalar(raw_draw)
            point = curve.scale(BASE_POINT, scalar)
            if point is None:
                raise ArithmeticError("nonzero base scalar produced infinity")
            candidates += 1
            targeted = _discriminating_branch(
                point, tuple(prefix), oracle.fault_model, manual=manual
            )
            if targeted is not None and oracle.multiply(point):
                prefix.append(1 - targeted)
                break
        else:
            raise RuntimeError("bounded scalar-candidate stage exhausted")
    prefix_value = 0
    for bit in prefix:
        prefix_value = (prefix_value << 1) | bit
    zero = prefix_value << 1
    one = zero | 1
    if curve.scale(BASE_POINT, zero) == public:
        recovered = zero
    elif curve.scale(BASE_POINT, one) == public:
        recovered = one
    else:
        raise RuntimeError("public key did not resolve the final scalar bit")
    return FaultAttackResult(recovered, oracle.queries, candidates, public)


def solve_full_width(secret: int, *, manual: bool = False) -> FaultAttackResult:
    """Run the 125-bit, no-fallback candidate route under the stated laws."""
    fault = deterministic_fault_fixed_manual if manual else deterministic_fault_fixed
    oracle = FaultOracle(
        secret, FULL_WIDTH_BITS, fault=fault, manual_arithmetic=manual
    )
    curve = MANUAL_WEIERSTRASS if manual else WEIERSTRASS
    public = curve.scale(BASE_POINT, secret)
    if public is None:
        raise ArithmeticError("nonzero base scalar produced infinity")
    return recover_with_scalar_candidates(oracle, public, manual=manual)


def solve(*, manual: bool = False) -> FaultAttackResult:
    public = WEIERSTRASS.scale(BASE_POINT, SECRET)
    fault = deterministic_fault_manual if manual else deterministic_fault
    return recover(
        FaultOracle(SECRET, SECRET_BITS, fault=fault), public, fault_model=fault
    )


def challenge66() -> bool:
    result = solve()
    return (
        result.recovered == SECRET
        and coefficient_trace(58, 6)
        == ((1, 1), (2, 1), (3, 3), (6, 1), (7, 7), (14, 14), (28, 1), (29, 29))
        and coefficient_trace(62, 6)
        == (
            (1, 1),
            (2, 1),
            (3, 3),
            (6, 1),
            (7, 7),
            (14, 1),
            (15, 15),
            (30, 1),
            (31, 31),
        )
    )


def main() -> None:
    result = solve()
    print(f"Recovered fault-oracle scalar: {result.recovered}")
    print(
        f"Oracle queries: {result.oracle_queries}; "
        f"points screened: {result.candidate_points}"
    )
    print(f"Offline bounded-log fallback used: {result.used_offline_fallback}")
    print("Every accepted bit inference came from a no-fault response: true")


if __name__ == "__main__":
    main()
