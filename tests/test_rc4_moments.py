"""Exact RC4 moment guards: rounding, ambiguity and population scope."""

from fractions import Fraction

import pytest

from Python.Set7.rc4_moments import (
    SCALE,
    EMPIRICAL_INTERIOR_MINIMUM_SAMPLES,
    TOTAL_MINIMUM_CALIBRATION_SAMPLES,
    check_empirical_interior_row,
    check_row,
    check_total_row,
    row_summary,
    upper_root_ratio_weight,
    upper_weights,
)
from Python.Set7.Solution7_56 import reference_counts


@pytest.mark.parametrize("a,b", [(1, 2), (2, 1), (1, 1), (137, 143), (143, 137)])
def test_signed_ceiling_and_upper_square_root(a, b):
    exact = Fraction((a - b) * (a + 3 * b), 4 * b * (a + b))
    weight = upper_root_ratio_weight(a, b)
    assert exact <= Fraction(weight, SCALE) < exact + Fraction(1, SCALE)
    assert SCALE + weight > 0
    assert (SCALE + weight) ** 2 * b >= SCALE**2 * a


def test_reference_weights_obey_the_proved_range():
    for reference in reference_counts():
        weights = upper_weights(reference)
        assert len(weights) == 255
        assert all(len(row) == 256 for row in weights)
        assert max(abs(weight) for row in weights for weight in row) <= SCALE // 16


@pytest.mark.parametrize("position", [0, 1])
def test_reference_self_fit_is_only_an_observed_guard(position):
    result = check_row(reference_counts()[position], position)
    assert result.observed_guard_passed
    assert result.sample_budget_met
    assert row_summary(result)["unconditionalFailureBoundCertified"] is False


@pytest.mark.parametrize("position", [0, 1])
@pytest.mark.parametrize("check", [check_row, check_total_row])
def test_flat_and_wrongly_shifted_laws_do_not_qualify(position, check):
    assert not check((1 << 36,) * 256, position).observed_guard_passed
    reference = reference_counts()[position]
    shifted = tuple(reference[value ^ 1] for value in range(256))
    assert not check(shifted, position).observed_guard_passed


def test_invalid_or_empty_calibration_is_rejected():
    for counts in [(), (0,) * 256, (-1,) + (1,) * 255, (True,) * 256]:
        with pytest.raises(ValueError):
            check_row(counts, 0)
    with pytest.raises(ValueError):
        check_row((1,) * 256, 2)
    with pytest.raises(ValueError):
        check_row((1,) * 256, True)
    with pytest.raises(ValueError):
        upper_root_ratio_weight(0, 1)


@pytest.mark.parametrize("position", [0, 1])
def test_total_profile_retains_uncertified_population_scope(position):
    result = check_total_row(reference_counts()[position], position)
    assert result.observed_guard_passed
    assert result.sample_budget_met
    summary = row_summary(result)
    assert summary["profile"] == "total"
    assert summary["unconditionalFailureBoundCertified"] is False


def test_total_budget_cannot_reuse_the_smaller_selective_sample_count():
    for count, expected in [
        (TOTAL_MINIMUM_CALIBRATION_SAMPLES - 1, False),
        (TOTAL_MINIMUM_CALIBRATION_SAMPLES, True),
    ]:
        histogram = (count,) + (0,) * 255
        assert check_total_row(histogram, 0).sample_budget_met is expected
    smaller = (100 * (1 << 27),) + (0,) * 255
    assert check_row(smaller, 0).sample_budget_met
    assert not check_total_row(smaller, 0).sample_budget_met


@pytest.mark.parametrize("position", [0, 1])
def test_pinned_paper_table_passes_arithmetic_evidence_thresholds(position):
    result = check_empirical_interior_row(reference_counts()[position], position)
    assert result.samples >= EMPIRICAL_INTERIOR_MINIMUM_SAMPLES
    assert result.sample_budget_met
    assert result.observed_guard_passed
    assert len(result.checks) == 255


@pytest.mark.parametrize("position", [0, 1])
def test_empirical_interior_test_rejects_flat_and_short_rows(position):
    flat = check_empirical_interior_row((1 << 31,) * 256, position)
    assert flat.sample_budget_met
    assert not flat.observed_guard_passed
    short = check_empirical_interior_row((1,) * 256, position)
    assert not short.sample_budget_met
    assert not short.observed_guard_passed
