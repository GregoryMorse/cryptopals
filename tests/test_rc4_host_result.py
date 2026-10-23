"""Exact scorer ties, negative scores and immutable complete-run evidence."""

import shutil

import pytest

from Python.Set7.Solution7_56 import (
    reference_counts,
    reference_integer_likelihood_margin,
    reference_integer_likelihood_margin_manual,
)
from scripts.cache_rc4_qualified import CACHE, FILES, verify


@pytest.mark.parametrize("position", [0, 1])
@pytest.mark.parametrize("count", [0, 1, 1 << 22])
def test_manual_margin_preserves_first_tie_even_for_negative_scores(position, count):
    row = (count,) * 256
    reference = reference_counts()[position]
    assert reference_integer_likelihood_margin_manual(row, reference) == (0, 0)
    assert reference_integer_likelihood_margin(row, reference) == (0, 0)


@pytest.mark.parametrize("shift", [0, 1, 128, 255])
@pytest.mark.parametrize("position", [0, 1])
def test_manual_and_reference_shifted_scores_agree(position, shift):
    reference = reference_counts()[position]
    row = tuple(reference[value ^ shift] for value in range(256))
    assert reference_integer_likelihood_margin_manual(row, reference) == (
        reference_integer_likelihood_margin(row, reference)
    )


@pytest.mark.parametrize("row", [(), (-1,) + (0,) * 255, (True,) * 256])
def test_manual_scorer_rejects_invalid_counts(row):
    with pytest.raises(ValueError, match="256 nonnegative bins"):
        reference_integer_likelihood_margin_manual(row, reference_counts()[0])


def test_saved_operational_experiment_is_complete_and_conditional():
    result = verify()
    assert result["calibrationSamples"] == 53_687_091_200
    assert result["attackQueries"] == 16_271_766_400
    assert result["certifiedByteMargins"] == 30
    assert result["populationHypothesisProved"] is False
    assert result["unconditionalFailureBoundCertified"] is False
    assert "calibration-rejection" in result["conditionalFailureIncludes"]


def test_saved_operational_cache_rejects_a_modified_histogram(tmp_path):
    for name in (*FILES, "manifest.json"):
        shutil.copyfile(CACHE / name, tmp_path / name)
    with (tmp_path / FILES[2]).open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError, match="cached file hash mismatch"):
        verify(tmp_path)
