"""Simplified SRP: an impersonated server checks a captured proof offline."""

from collections.abc import Iterable
from dataclasses import dataclass
from hmac import compare_digest

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set5.arithmetic import modexp, random_below, random_below_manual
from Python.Set5.Solution5_33 import P
from Python.Set5.Solution5_36 import (
    IDENTITY,
    PASSWORD,
    G,
    SrpClient,
    SrpHello,
    SrpRegistration,
    password_exponent,
    password_exponent_manual,
    proof_for,
    proof_for_manual,
    register,
)

WORDS = ("password", "letmein", "hunter2", "cryptopals", PASSWORD, "swordfish")


@dataclass(frozen=True)
class SimpleChallenge:
    salt: bytes
    public: int
    scrambling: int


class SimpleSrpClient(SrpClient):
    def respond(self, challenge: SimpleChallenge) -> bytes:
        if self._used:
            raise ValueError("This client login has already produced its proof")
        self._used = True
        if (
            len(challenge.salt) != 16
            or not 0 < challenge.public < P
            or not 0 < challenge.scrambling < 2**128
        ):
            raise ValueError("Invalid simplified-SRP challenge")
        derive_x = password_exponent_manual if self._manual else password_exponent
        derive = proof_for_manual if self._manual else proof_for
        x = derive_x(challenge.salt, self._password)
        secret = modexp(challenge.public, self._private + challenge.scrambling * x, P)
        return derive(secret, challenge.salt)


class SimpleSrpSession:
    def __init__(
        self, challenge: SimpleChallenge, expected: bytes, *, manual: bool = False
    ):
        self.challenge = SimpleChallenge(
            bytes(challenge.salt), challenge.public, challenge.scrambling
        )
        self._expected, self._used, self._manual = bytes(expected), False, manual

    def verify(self, proof: bytes) -> bool:
        if self._used:
            return False
        self._used = True
        if not self._manual:
            return compare_digest(self._expected, proof)
        if len(self._expected) != len(proof):
            return False
        difference = 0
        for index in range(len(proof)):
            difference |= self._expected[index] ^ proof[index]
        return difference == 0


class SimpleSrpServer:
    def __init__(
        self,
        registration: SrpRegistration,
        *,
        entropy: Entropy | None = None,
        private: int | None = None,
        scrambling: int | None = None,
        manual: bool = False,
    ):
        if len(registration.salt) != 16 or not 0 < registration.verifier < P:
            raise ValueError("Invalid registration")
        if private is not None and not 1 <= private < P:
            raise ValueError("Invalid server exponent")
        if scrambling is not None and not 0 < scrambling < 2**128:
            raise ValueError("Invalid scrambling value")
        self._registration, self._entropy = registration, entropy or SecureEntropy()
        self._private, self._scrambling, self._manual = private, scrambling, manual

    def begin(self, hello: SrpHello) -> SimpleSrpSession:
        if hello.identity != self._registration.identity or not 0 < hello.public < P:
            raise ValueError("Invalid simplified-SRP hello")
        sample = random_below_manual if self._manual else random_below
        b = (
            1 + sample(P - 1, self._entropy)
            if self._private is None
            else self._private
        )
        u = (
            1 + sample(2**128 - 1, self._entropy)
            if self._scrambling is None
            else self._scrambling
        )
        challenge = SimpleChallenge(self._registration.salt, modexp(G, b, P), u)
        secret = modexp(hello.public * modexp(self._registration.verifier, u, P), b, P)
        derive = proof_for_manual if self._manual else proof_for
        return SimpleSrpSession(
            challenge, derive(secret, challenge.salt), manual=self._manual
        )


@dataclass(frozen=True)
class DictionaryCapture:
    hello: SrpHello
    challenge: SimpleChallenge
    proof: bytes


class DictionaryServer:
    """Owns its chosen b, salt and u. It never sees the client's password or a."""

    def __init__(
        self, *, private: int = 1, scrambling: int = 1, salt: bytes = bytes(16),
        manual: bool = False,
    ):
        if not 1 <= private < P or not 0 < scrambling < 2**128 or len(salt) != 16:
            raise ValueError("Invalid dictionary-server parameters")
        self._private, self._manual = private, manual
        self.challenge = SimpleChallenge(bytes(salt), modexp(G, private, P), scrambling)

    def capture(self, client: SimpleSrpClient) -> DictionaryCapture:
        # Only the client's public protocol API is accessed.
        return DictionaryCapture(
            client.hello, self.challenge, client.respond(self.challenge)
        )

    def recover(
        self, capture: DictionaryCapture, words: Iterable[str]
    ) -> tuple[str, ...]:
        if capture.challenge != self.challenge:
            raise ValueError("Capture belongs to a different chosen server challenge")
        matches = []
        seen: list[str] = []
        derive_x = password_exponent_manual if self._manual else password_exponent
        derive = proof_for_manual if self._manual else proof_for
        for word in words if self._manual else dict.fromkeys(words):
            if self._manual:
                if word in seen:
                    continue
                seen.append(word)
            x = derive_x(capture.challenge.salt, word)
            verifier = modexp(G, x, P)
            secret = modexp(
                capture.hello.public
                * modexp(verifier, capture.challenge.scrambling, P),
                self._private,
                P,
            )
            expected = derive(secret, capture.challenge.salt)
            if self._manual:
                if len(expected) != len(capture.proof):
                    continue
                difference = 0
                for index in range(len(expected)):
                    difference |= expected[index] ^ capture.proof[index]
                accepted = difference == 0
            else:
                accepted = compare_digest(expected, capture.proof)
            if accepted:
                matches.append(word)
        return tuple(matches)


def solve() -> tuple[bool, tuple[str, ...]]:
    registration = register(
        IDENTITY, PASSWORD, salt=FixtureEntropy(b"SRP salt").bytes(16)
    )
    server = SimpleSrpServer(registration, private=379, scrambling=1234567)
    honest = SimpleSrpClient(IDENTITY, PASSWORD, private=271)
    session = server.begin(honest.hello)
    accepted = session.verify(honest.respond(session.challenge))
    attacker = DictionaryServer()
    captured = attacker.capture(SimpleSrpClient(IDENTITY, PASSWORD, private=271))
    return accepted, attacker.recover(captured, WORDS)


def solve_manual() -> tuple[bool, tuple[str, ...]]:
    registration = register(
        IDENTITY, PASSWORD, salt=FixtureEntropy(b"SRP salt").bytes(16), manual=True
    )
    server = SimpleSrpServer(
        registration, private=379, scrambling=1234567, manual=True
    )
    honest = SimpleSrpClient(IDENTITY, PASSWORD, private=271, manual=True)
    session = server.begin(honest.hello)
    accepted = session.verify(honest.respond(session.challenge))
    attacker = DictionaryServer(manual=True)
    captured = attacker.capture(
        SimpleSrpClient(IDENTITY, PASSWORD, private=271, manual=True)
    )
    return accepted, attacker.recover(captured, WORDS)


def challenge38() -> bool:
    result = solve()
    return result == solve_manual() and result == (True, (PASSWORD,))


def main() -> None:
    accepted, recovered = solve()
    print(f"Honest simplified SRP accepted: {str(accepted).lower()}")
    print("Offline password candidates: " + " | ".join(recovered))


if __name__ == "__main__":
    main()
