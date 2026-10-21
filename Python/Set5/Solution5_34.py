"""A protocol relay replaces public DH values and reads both CBC directions."""

from dataclasses import dataclass
from typing import Protocol

from Python.entropy import Entropy, FixtureEntropy
from Python.Set5.Solution5_33 import (
    DEFAULT_GROUP,
    DhGroup,
    DhParticipant,
    Packet,
    open_packet,
    open_packet_manual,
    session_key,
    session_key_manual,
)

MESSAGE = b"Meet me at the public Cryptopals classroom."


class DhRelay(Protocol):
    @property
    def intercepted(self) -> tuple[bytes, ...]: ...
    def negotiate(self, group: DhGroup) -> DhGroup: ...
    def to_bob(self, public: int) -> int: ...
    def to_alice(self, public: int) -> int: ...
    def relay(self, packet: Packet, *, from_alice: bool) -> Packet: ...


class PublicKeyMitm:
    def __init__(self, *, manual: bool = False):
        self._manual = manual
        self._modulus: int | None = None
        self._intercepted: list[bytes] = []

    @property
    def intercepted(self) -> tuple[bytes, ...]:
        return tuple(self._intercepted)

    def negotiate(self, group: DhGroup) -> DhGroup:
        self._modulus = group.modulus
        return group

    def to_bob(self, public: int) -> int:
        if self._modulus is None:
            raise ValueError("Observe the group before replacing public values")
        return self._modulus

    def to_alice(self, public: int) -> int:
        return self.to_bob(public)

    def relay(self, packet: Packet, *, from_alice: bool) -> Packet:
        derive = session_key_manual if self._manual else session_key
        open_message = open_packet_manual if self._manual else open_packet
        self._intercepted.append(open_message(packet, derive(0)))
        return packet


@dataclass(frozen=True)
class EchoExchange:
    request: Packet
    reply: Packet
    bob_received: bytes
    echoed: bytes
    intercepted: tuple[bytes, ...]


def exchange(
    message: bytes,
    *,
    group: DhGroup = DEFAULT_GROUP,
    alice_private: int | None = None,
    bob_private: int | None = None,
    alice_entropy: Entropy | None = None,
    bob_entropy: Entropy | None = None,
    relay: DhRelay | None = None,
    hardened: bool = False,
    manual: bool = False,
) -> EchoExchange:
    alice = DhParticipant(
        group, private=alice_private, entropy=alice_entropy, hardened=hardened,
        manual=manual
    )
    bob_group = relay.negotiate(group) if relay is not None else group
    bob = DhParticipant(
        bob_group, private=bob_private, entropy=bob_entropy, hardened=hardened,
        manual=manual
    )
    bob.accept_peer(relay.to_bob(alice.public) if relay is not None else alice.public)
    alice.accept_peer(relay.to_alice(bob.public) if relay is not None else bob.public)
    request = alice.seal(message)
    delivered = relay.relay(request, from_alice=True) if relay is not None else request
    received = bob.open(delivered)
    reply = bob.seal(received)
    delivered_reply = (
        relay.relay(reply, from_alice=False) if relay is not None else reply
    )
    return EchoExchange(
        request,
        reply,
        received,
        alice.open(delivered_reply),
        relay.intercepted if relay is not None else (),
    )


def fixture_exchange(
    relay: DhRelay | None = None,
    *,
    alice_private: int = 17,
    bob_private: int = 29,
    message: bytes = MESSAGE,
    group: DhGroup = DEFAULT_GROUP,
    hardened: bool = False,
    manual: bool = False,
) -> EchoExchange:
    return exchange(
        message,
        group=group,
        alice_private=alice_private,
        bob_private=bob_private,
        alice_entropy=FixtureEntropy(b"DH Alice"),
        bob_entropy=FixtureEntropy(b"DH Bob"),
        relay=relay,
        hardened=hardened,
        manual=manual,
    )


def solve() -> EchoExchange:
    return fixture_exchange(PublicKeyMitm())


def challenge34() -> bool:
    honest, attacked = fixture_exchange(), solve()
    manual_honest = fixture_exchange(manual=True)
    manual_attacked = fixture_exchange(PublicKeyMitm(manual=True), manual=True)
    return (
        manual_honest == honest
        and manual_attacked == attacked
        and honest.echoed == MESSAGE
        and attacked.bob_received == attacked.echoed == MESSAGE
        and attacked.intercepted == (MESSAGE, MESSAGE)
    )


def main() -> None:
    result = solve()
    print("Intercepted Alice: " + result.intercepted[0].decode("ascii"))
    print("Intercepted Bob: " + result.intercepted[1].decode("ascii"))


if __name__ == "__main__":
    main()
