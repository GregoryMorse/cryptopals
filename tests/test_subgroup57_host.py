"""Protocol-route and rejection controls for the certified subgroup attack."""

import pytest

from Python.Set8 import Solution8_57 as solution
from Python.Set8 import number_theory, protocol


def test_manual_protocol_never_calls_platform_crypto(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("manual route called platform crypto or gcd")

    for name in ("sha256", "digest", "compare_digest"):
        monkeypatch.setattr(protocol, name, forbidden)
    monkeypatch.setattr(number_theory, "gcd", forbidden)
    victim = protocol.MultiplicativeVictim(4, solution.P)
    assert solution.recover_residue(victim, 5, manual=True) == 4
    assert solution.honest_exchange(manual=True)
    assert number_theory.crt((3, 5), (4, 6), manual=True) == (11, 12)


@pytest.mark.parametrize("value", [0, 1, 255, 256, 2**512 - 1])
def test_manual_transcript_bytes_and_tag_equal_reference(value):
    reference = protocol.encode_integer(value)
    assert protocol.encode_integer(value, manual=True) == reference
    packet = protocol.AuthenticatedMessage(protocol.MESSAGE, protocol.mac(reference))
    assert protocol.tag_matches(packet, reference, manual=True)
    assert protocol.mac(reference, manual=True) == packet.tag
    malformed = protocol.AuthenticatedMessage(packet.message, packet.tag[:-1])
    assert not protocol.tag_matches(malformed, reference, manual=True)


@pytest.mark.parametrize("manual", [False, True])
def test_forged_residue_transcript_reaches_final_public_rejection(monkeypatch, manual):
    def exchange(self, peer_public, **kwargs):
        encoded = protocol.encode_integer(1, manual=kwargs.get("manual", False))
        return protocol.AuthenticatedMessage(
            protocol.MESSAGE, protocol.mac(encoded, manual=kwargs.get("manual", False))
        )

    monkeypatch.setattr(protocol.MultiplicativeVictim, "exchange", exchange)
    with pytest.raises(RuntimeError, match="public-key verification"):
        solution.solve(1, manual=manual)


@pytest.mark.parametrize("manual", [False, True])
def test_unmatched_packet_exhausts_finite_tag_scan(monkeypatch, manual):
    def exchange(self, peer_public, **kwargs):
        return protocol.AuthenticatedMessage(protocol.MESSAGE, b"")

    monkeypatch.setattr(protocol.MultiplicativeVictim, "exchange", exchange)
    with pytest.raises(RuntimeError, match="subgroup residue"):
        solution.recover_residue(
            protocol.MultiplicativeVictim(1, solution.P), 2, manual=manual
        )


@pytest.mark.parametrize("left,right", [(0, 0), (0, 9), (-42, 18), (2**128, 36)])
def test_manual_euclid_agrees_with_reference(left, right):
    assert number_theory.gcd_manual(left, right) == number_theory.gcd(left, right)
