"""Attack transcripts must agree with the real oracles and reject forged bands."""

import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from check_padding_oracle_transcript import python_transcript, verify_transcript


@pytest.fixture(scope="module")
def receipt():
    reference = python_transcript()
    assert python_transcript(manual=True) == reference
    assert verify_transcript(reference) == {
        "queries": 81474,
        "rounds": 223,
        "bands": 381,
        "quotient_gap_checks": 157,
        "maximum_intervals": 2,
    }
    return reference


@pytest.mark.parametrize("corruption", ["gap", "window", "transition", "stop", "fixture"])
def test_forged_transcript_rejected(receipt, corruption):
    forged = copy.deepcopy(receipt)
    if corruption == "gap":
        forged["bands"][0]["first"] = "14234"
    elif corruption == "window":
        first_single = next(band for band in forged["bands"] if band["phase"] == "single")
        first_single["last"] = str(int(first_single["last"]) + 1)
    elif corruption == "transition":
        forged["steps"][0]["after"] = [["0", "0"]]
    elif corruption == "stop":
        forged["steps"] = forged["steps"][:-1]
    else:
        forged["ciphertext"] = "1"
    with pytest.raises(AssertionError):
        verify_transcript(forged)
