"""Cross-check the host's first-16-pivot coordinates against fixed vectors."""

import pytest

from Python.Set7.Solution7_56 import (
    key_from_ksa_first_pivots,
    ksa_first_pivots,
)


@pytest.mark.parametrize(
    ("key", "pivots"),
    [
        (bytes(16), bytes.fromhex("00010305090b111820242e303c495766")),
        (bytes(range(1, 17)), bytes.fromhex("0103080c15202d3c475a6f8693aecbea")),
        (bytes.fromhex("ebb46227c6cc8b37641910833222772a"), None),
    ],
)
def test_first_16_pivot_bijection(key: bytes, pivots: bytes | None):
    observed = ksa_first_pivots(key)
    if pivots is not None:
        assert observed == pivots
    assert key_from_ksa_first_pivots(observed) == key
    assert ksa_first_pivots(key_from_ksa_first_pivots(observed)) == observed


def test_pivot_coordinates_reject_non_128_bit_inputs():
    with pytest.raises(ValueError):
        ksa_first_pivots(bytes(15))
    with pytest.raises(ValueError):
        key_from_ksa_first_pivots(bytes(17))
