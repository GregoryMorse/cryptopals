"""Bounded linear cache parity with the fast dictionary oracle route."""

import pytest

from Python.Set8 import Solution8_64 as gcm
from Python.Set8.gcm import GcmPacket


def test_manual_cache_matches_dictionary_across_eviction(monkeypatch):
    monkeypatch.setattr(gcm, "authenticate", lambda _key, _packet: True)
    monkeypatch.setattr(gcm, "authentication_key", lambda _key: 0)
    monkeypatch.setattr(gcm, "variable_maps", lambda: range(gcm.VARIABLES))
    monkeypatch.setattr(gcm, "apply_rows", lambda index, _key: index)
    baseline = GcmPacket(bytes(12), bytes(16 * gcm.MESSAGE_BLOCKS), b"", bytes(4))
    fast = gcm.TruncatedTagOracle(bytes(16), baseline)
    manual = gcm.TruncatedTagOracle(bytes(16), baseline, manual_cache=True)
    tweak = 0
    for bit in range(257):
        tweak ^= 1 << bit
        assert fast.accepts_tweak(tweak) == manual.accepts_tweak(tweak)
    assert len(fast._TruncatedTagOracle__delta_effects) == 1
    assert len(manual._TruncatedTagOracle__linear_delta_effects) == 1
    for bit in (0, 256):
        tweak ^= 1 << bit
        assert fast.accepts_tweak(tweak) == manual.accepts_tweak(tweak)
    assert fast.queries == manual.queries == 259
    for oracle in (fast, manual):
        with pytest.raises(ValueError):
            oracle.accepts_tweak(0)
        assert oracle.queries == 259
