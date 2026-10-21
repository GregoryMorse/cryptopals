"""Exact preflight checks for the RC4 fixed-reference score moments.

This checks 510 scalar moments, without requiring per-bin population
closeness to the paper's table. Passing sampled checks is statistical
qualification; it does not prove that calibration rejection is rare.
"""

from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache

from .Solution7_56 import reference_counts

SCALE_BITS = 64
SCALE = 1 << SCALE_BITS
MINIMUM_CALIBRATION_SAMPLES = 100 * (1 << 27)
TOTAL_MINIMUM_CALIBRATION_SAMPLES = 100 * (1 << 29)
EMPIRICAL_INTERIOR_MINIMUM_SAMPLES = 1 << 39
MOMENT_GAP = Fraction(1, 1 << 22)


@dataclass(frozen=True)
class MomentParameters:
    variance_cap: Fraction
    mean_radius: Fraction
    variance_radius: Fraction


PARAMETERS = (
    MomentParameters(Fraction(1, 1 << 18), Fraction(1, 1 << 21), Fraction(1, 1 << 21)),
    MomentParameters(Fraction(1, 1 << 19), Fraction(1, 1 << 22), Fraction(1, 1 << 22)),
)

TOTAL_PARAMETERS = (
    MomentParameters(Fraction(1, 1 << 18), Fraction(1, 1 << 22), Fraction(1, 1 << 22)),
    MomentParameters(Fraction(1, 1 << 19), Fraction(1, 1 << 23), Fraction(1, 1 << 23)),
)


def upper_root_ratio_weight(numerator: int, denominator: int) -> int:
    """Ceil 2^64 times a rational upper bound for sqrt(a/b)-1.

    One Newton step from (1+a/b)/2 gives
    U=(a*a+6*a*b+b*b)/(4*b*(a+b)). Its squared error is
    U*U-a/b=(a-b)^4/(16*b*b*(a+b)^2), so no floating point or
    unverified square root is needed. Signed ceiling rounds upward.
    """
    if type(numerator) is not int or type(denominator) is not int:
        raise TypeError("RC4 reference counts must be integers")
    if numerator <= 0 or denominator <= 0:
        raise ValueError("RC4 reference counts must be positive")
    top = SCALE * (numerator - denominator) * (numerator + 3 * denominator)
    bottom = 4 * denominator * (numerator + denominator)
    return -(-top // bottom)


@lru_cache(maxsize=2)
def upper_weights(reference: tuple[int, ...]) -> tuple[tuple[int, ...], ...]:
    if len(reference) != 256 or any(
        type(value) is not int or value <= 0 for value in reference
    ):
        raise ValueError("RC4 reference requires 256 positive integer counts")
    return tuple(
        tuple(
            upper_root_ratio_weight(reference[value ^ shift], reference[value])
            for value in range(256)
        )
        for shift in range(1, 256)
    )


@dataclass(frozen=True)
class MomentCheck:
    shift: int
    weighted_sum: int
    weighted_square_sum: int
    range_passed: bool
    mean_passed: bool
    variance_passed: bool

    @property
    def passed(self) -> bool:
        return self.range_passed and self.mean_passed and self.variance_passed


@dataclass(frozen=True)
class RowCheck:
    position: int
    samples: int
    checks: tuple[MomentCheck, ...]
    total_calibration: bool = False

    @property
    def observed_guard_passed(self) -> bool:
        return all(check.passed for check in self.checks)

    @property
    def sample_budget_met(self) -> bool:
        minimum = (
            TOTAL_MINIMUM_CALIBRATION_SAMPLES
            if self.total_calibration
            else MINIMUM_CALIBRATION_SAMPLES
        )
        return self.samples >= minimum


@dataclass(frozen=True)
class EmpiricalInteriorRowCheck:
    """A predeclared high-confidence test of the RC4 population premise.

    The false-certification bound needs IID uniform 128-bit keys independent
    of the paper table used to choose weights. A passing table is evidence for
    the premise, not a deductive proof of it.
    """

    position: int
    samples: int
    checks: tuple[MomentCheck, ...]

    @property
    def observed_guard_passed(self) -> bool:
        return all(check.passed for check in self.checks)

    @property
    def sample_budget_met(self) -> bool:
        return self.samples >= EMPIRICAL_INTERIOR_MINIMUM_SAMPLES


def check_row(histogram: tuple[int, ...], position: int) -> RowCheck:
    """Check integer mean/second-moment inequalities for z16 or z32.

    The reference, parameters and sample budget must be fixed before a
    new validation experiment. Reusing a fitted diagnostic is not a fresh
    calibration certificate. No cookie bytes enter these comparisons.
    """
    return _check_row(histogram, position, total_calibration=False)


def check_total_row(histogram: tuple[int, ...], position: int) -> RowCheck:
    """Guard for the full-rejection route; actual-law interior is still unproved.

    Its budget is four times the selective route and its deviation radii
    are halved. Passing observed guards does not prove the population
    conditions needed to bound calibration rejection.
    """
    return _check_row(histogram, position, total_calibration=True)


def check_empirical_interior_row(
    histogram: tuple[int, ...], position: int
) -> EmpiricalInteriorRowCheck:
    """Test the exact `RC4EmpiricalInterior` thresholds using integer counts.

    Under fresh IID uniform-key sampling independent of the fixed weights,
    both rows passing with at least 2^39 samples has false-certification
    probability at most 2^-130. The published table meets the arithmetic
    thresholds, but was used to choose weights and cannot certify itself.
    """
    base = check_total_row(histogram, position)
    first_bound = (
        -(3 * (1 << 42) + (1 << 41))
        if position == 0
        else -((1 << 43) + 3 * (1 << 38))
    ) * base.samples
    second_bound = (
        (7 * (1 << 107) - (1 << 101))
        if position == 0
        else (7 * (1 << 106) - (1 << 101))
    ) * base.samples
    return EmpiricalInteriorRowCheck(
        position,
        base.samples,
        tuple(
            MomentCheck(
                check.shift,
                check.weighted_sum,
                check.weighted_square_sum,
                check.range_passed,
                check.weighted_sum <= first_bound,
                check.weighted_square_sum <= second_bound,
            )
            for check in base.checks
        ),
    )


def _check_row(
    histogram: tuple[int, ...], position: int, *, total_calibration: bool
) -> RowCheck:
    if type(position) is not int or position not in (0, 1):
        raise ValueError("RC4 moment position must be 0 (z16) or 1 (z32)")
    if len(histogram) != 256 or any(
        type(value) is not int or value < 0 for value in histogram
    ):
        raise ValueError("RC4 histogram requires 256 nonnegative integer counts")
    samples = sum(histogram)
    if samples == 0:
        raise ValueError("RC4 moment check needs at least one sample")
    parameters = (TOTAL_PARAMETERS if total_calibration else PARAMETERS)[position]
    mean_bound = -(MOMENT_GAP + parameters.mean_radius) * SCALE * samples
    square_bound = (
        (parameters.variance_cap - parameters.variance_radius) * SCALE**2 * samples
    )
    checks = []
    for shift, weights in enumerate(upper_weights(reference_counts()[position]), 1):
        weighted_sum = sum(
            count * weight for count, weight in zip(histogram, weights, strict=True)
        )
        weighted_square_sum = sum(
            count * weight**2 for count, weight in zip(histogram, weights, strict=True)
        )
        checks.append(
            MomentCheck(
                shift,
                weighted_sum,
                weighted_square_sum,
                all(abs(weight) <= SCALE // 16 for weight in weights),
                weighted_sum <= mean_bound,
                weighted_square_sum <= square_bound,
            )
        )
    return RowCheck(position, samples, tuple(checks), total_calibration)


def row_summary(result: RowCheck) -> dict:
    """Compact diagnostic output; never labels an unconditional guarantee."""
    parameters = (TOTAL_PARAMETERS if result.total_calibration else PARAMETERS)[
        result.position
    ]
    mean_slack = min(
        -(MOMENT_GAP + parameters.mean_radius)
        - Fraction(check.weighted_sum, SCALE * result.samples)
        for check in result.checks
    )
    variance_slack = min(
        parameters.variance_cap
        - parameters.variance_radius
        - Fraction(check.weighted_square_sum, SCALE**2 * result.samples)
        for check in result.checks
    )
    return {
        "position": "z16" if result.position == 0 else "z32",
        "profile": "total" if result.total_calibration else "selective",
        "samples": result.samples,
        "shifts": len(result.checks),
        "observedGuardPassed": result.observed_guard_passed,
        "sampleBudgetMet": result.sample_budget_met,
        "meanSlack": str(mean_slack),
        "varianceSlack": str(variance_slack),
        "failedShifts": [check.shift for check in result.checks if not check.passed],
        "unconditionalFailureBoundCertified": False,
    }
