"""Translate negotiated-group DH traffic using only wire data and public framing."""

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set5.Solution5_33 import (
    DhGroup,
    P,
    Packet,
    open_packet,
    open_packet_manual,
    seal_packet,
    seal_packet_manual,
    session_key,
    session_key_manual,
)
from Python.Set5.Solution5_34 import MESSAGE, EchoExchange, fixture_exchange


class GeneratorMitm:
    """Alice keeps g=2; Bob sees the injected group. Their keys can differ."""

    def __init__(
        self, generator: int, *, entropy: Entropy | None = None, manual: bool = False
    ):
        self._generator, self._entropy, self._manual = (
            generator, entropy or SecureEntropy(), manual
        )
        self._modulus: int | None = None
        self._alice_key: bytes | None = None
        self._bob_key: bytes | None = None
        self._intercepted: list[bytes] = []

    @property
    def intercepted(self) -> tuple[bytes, ...]:
        return tuple(self._intercepted)

    def negotiate(self, group: DhGroup) -> DhGroup:
        if self._generator not in (1, group.modulus, group.modulus - 1):
            raise ValueError("This attack targets g=1, g=p or g=p-1")
        self._modulus = group.modulus
        derive = session_key_manual if self._manual else session_key
        self._bob_key = derive(0 if self._generator == group.modulus else 1)
        return DhGroup(group.modulus, self._generator)

    def to_bob(self, public: int) -> int:
        if self._modulus is None:
            raise ValueError(
                "Observe negotiation before replacing Alice's public value"
            )
        return 0 if self._generator == self._modulus else 1

    def to_alice(self, public: int) -> int:
        return public

    def relay(self, packet: Packet, *, from_alice: bool) -> Packet:
        if self._modulus is None or self._bob_key is None:
            raise ValueError("Complete the public handshake first")
        derive = session_key_manual if self._manual else session_key
        open_message = open_packet_manual if self._manual else open_packet
        seal = seal_packet_manual if self._manual else seal_packet
        if from_alice:
            secrets = (
                (0,)
                if self._generator == self._modulus
                else (
                    (1, self._modulus - 1)
                    if self._generator == self._modulus - 1
                    else (1,)
                )
            )
            matches = []
            for secret in secrets:
                key = derive(secret)
                try:
                    matches.append((key, open_message(packet, key)))
                except ValueError:
                    continue
            if len(matches) != 1:
                raise ValueError(
                    "Public protocol framing did not identify a unique key"
                )
            self._alice_key, message = matches[0]
            target_key = self._bob_key
        else:
            if self._alice_key is None:
                raise ValueError("Observe Alice's request before relaying the response")
            message = open_message(packet, self._bob_key)
            target_key = self._alice_key
        self._intercepted.append(message)
        return seal(message, target_key, self._entropy)


def solve() -> tuple[EchoExchange, ...]:
    return tuple(
        fixture_exchange(
            GeneratorMitm(generator, entropy=FixtureEntropy(b"DH relay")),
            alice_private=a,
            bob_private=b,
        )
        for generator in (1, P, P - 1)
        for a in (1, 2)
        for b in (1, 2)
    )


def solve_manual() -> tuple[EchoExchange, ...]:
    return tuple(
        fixture_exchange(
            GeneratorMitm(
                generator, entropy=FixtureEntropy(b"DH relay"), manual=True
            ),
            alice_private=a,
            bob_private=b,
            manual=True,
        )
        for generator in (1, P, P - 1)
        for a in (1, 2)
        for b in (1, 2)
    )


def challenge35() -> bool:
    if solve_manual() != solve():
        return False
    return all(
        result.echoed == result.bob_received == MESSAGE
        and result.intercepted == (MESSAGE, MESSAGE)
        for result in solve()
    )


def main() -> None:
    results = solve()
    for index, name in enumerate(("1", "p", "p-1")):
        success = sum(
            result.intercepted == (MESSAGE, MESSAGE)
            for result in results[4 * index : 4 * index + 4]
        )
        print(f"g={name}: {success}/4 exponent-parity cases intercepted and echoed")


if __name__ == "__main__":
    main()
