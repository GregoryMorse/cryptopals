"""Challenge SRP with separate registration, client, server and one-use sessions."""

from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
from hmac import digest as hmac_digest

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set5.arithmetic import (
    decode_integer_manual,
    encode_fields,
    encode_fields_manual,
    encode_integer,
    encode_integer_manual,
    encode_utf8_manual,
    modexp,
    random_below,
    random_below_manual,
)
from Python.Set5.sha256_manual import digest as sha256_manual
from Python.Set5.sha256_manual import hmac_digest as hmac_sha256_manual
from Python.Set5.Solution5_33 import P

IDENTITY = "alice@example.test"
PASSWORD = "correct horse battery staple"
G, K_MULTIPLIER = 2, 3


def password_exponent(salt: bytes, password: str) -> int:
    return int.from_bytes(sha256(salt + password.encode("utf-8")).digest(), "big")


def scrambling(public: int, server_public: int) -> int:
    return int.from_bytes(sha256(encode_fields(public, server_public)).digest(), "big")


def proof_for(secret: int, salt: bytes) -> bytes:
    key = sha256(encode_integer(secret)).digest()
    return hmac_digest(key, salt, "sha256")


def password_exponent_manual(salt: bytes, password: str) -> int:
    return decode_integer_manual(sha256_manual(salt + encode_utf8_manual(password)))


def scrambling_manual(public: int, server_public: int) -> int:
    return decode_integer_manual(
        sha256_manual(encode_fields_manual(public, server_public))
    )


def proof_for_manual(secret: int, salt: bytes) -> bytes:
    key = sha256_manual(encode_integer_manual(secret))
    return hmac_sha256_manual(key, salt)


def _equal_manual(expected: bytes, presented: bytes) -> bool:
    if len(expected) != len(presented):
        return False
    difference = 0
    for index in range(len(expected)):
        difference |= expected[index] ^ presented[index]
    return difference == 0


@dataclass(frozen=True)
class SrpRegistration:
    identity: str
    salt: bytes
    verifier: int


def register(
    identity: str,
    password: str,
    *,
    salt: bytes | None = None,
    entropy: Entropy | None = None,
    manual: bool = False,
) -> SrpRegistration:
    if not identity:
        raise ValueError("Identity must be nonempty")
    salt = (entropy or SecureEntropy()).bytes(16) if salt is None else bytes(salt)
    if len(salt) != 16:
        raise ValueError("Use a 16-byte salt")
    derive = password_exponent_manual if manual else password_exponent
    return SrpRegistration(identity, salt, modexp(G, derive(salt, password), P))


@dataclass(frozen=True)
class SrpHello:
    identity: str
    public: int


@dataclass(frozen=True)
class SrpChallenge:
    salt: bytes
    public: int


class SrpSession:
    def __init__(
        self, challenge: SrpChallenge, expected: bytes, *, manual: bool = False
    ):
        self.challenge = challenge
        self._expected, self._used, self._manual = bytes(expected), False, manual

    def verify(self, proof: bytes) -> bool:
        if self._used:
            return False
        self._used = True
        return (
            _equal_manual(self._expected, proof)
            if self._manual
            else compare_digest(self._expected, proof)
        )


class SrpServer:
    """Stores a verifier, never the password; each login has independent state."""

    def __init__(
        self,
        registration: SrpRegistration,
        *,
        entropy: Entropy | None = None,
        private: int | None = None,
        hardened: bool = False,
        manual: bool = False,
    ):
        if len(registration.salt) != 16 or not 0 < registration.verifier < P:
            raise ValueError("Invalid SRP registration")
        if private is not None and not 1 <= private < P:
            raise ValueError("Server exponent must be in 1..N-1")
        self._registration, self._entropy = registration, entropy or SecureEntropy()
        self._private, self._hardened, self._manual = private, hardened, manual

    def begin(self, hello: SrpHello) -> SrpSession:
        if hello.identity != self._registration.identity or hello.public < 0:
            raise ValueError("Unknown identity or invalid public value")
        if self._hardened and not 0 < hello.public < P:
            raise ValueError("Rejected zero or noncanonical SRP public value")
        b = (
            1 + (random_below_manual if self._manual else random_below)(
                P - 1, self._entropy
            )
            if self._private is None
            else self._private
        )
        v, salt = self._registration.verifier, self._registration.salt
        public = (K_MULTIPLIER * v + modexp(G, b, P)) % P
        scramble = scrambling_manual if self._manual else scrambling
        u = scramble(hello.public, public)
        if public == 0 or u == 0:
            raise ValueError("Degenerate server challenge")
        secret = modexp(hello.public * modexp(v, u, P), b, P)
        derive = proof_for_manual if self._manual else proof_for
        return SrpSession(
            SrpChallenge(salt, public), derive(secret, salt), manual=self._manual
        )


class SrpClient:
    def __init__(
        self,
        identity: str,
        password: str,
        *,
        private: int | None = None,
        entropy: Entropy | None = None,
        manual: bool = False,
    ):
        source = entropy or SecureEntropy()
        sample = random_below_manual if manual else random_below
        self._private = 1 + sample(P - 1, source) if private is None else private
        if not identity or not 1 <= self._private < P:
            raise ValueError("Use an identity and a client exponent in 1..N-1")
        self._password, self._used, self._manual = password, False, manual
        self.hello = SrpHello(identity, modexp(G, self._private, P))

    def respond(self, challenge: SrpChallenge) -> bytes:
        if self._used:
            raise ValueError("This client login has already produced its proof")
        self._used = True
        if len(challenge.salt) != 16 or not 0 < challenge.public < P:
            raise ValueError("Rejected server challenge")
        derive_x = password_exponent_manual if self._manual else password_exponent
        scramble = scrambling_manual if self._manual else scrambling
        x = derive_x(challenge.salt, self._password)
        u = scramble(self.hello.public, challenge.public)
        if u == 0:
            raise ValueError("Scrambling parameter must be nonzero")
        base = (challenge.public - K_MULTIPLIER * modexp(G, x, P)) % P
        derive = proof_for_manual if self._manual else proof_for
        return derive(modexp(base, self._private + u * x, P), challenge.salt)


@dataclass(frozen=True)
class AuthenticationResult:
    accepted: bool
    wrong_password_rejected: bool
    proof: bytes


def fixture_server(*, hardened: bool = False, manual: bool = False) -> SrpServer:
    registration = register(
        IDENTITY, PASSWORD, salt=FixtureEntropy(b"SRP salt").bytes(16),
        manual=manual
    )
    return SrpServer(registration, private=379, hardened=hardened, manual=manual)


def solve() -> AuthenticationResult:
    server = fixture_server()
    client = SrpClient(IDENTITY, PASSWORD, private=271)
    session = server.begin(client.hello)
    proof = client.respond(session.challenge)
    wrong = SrpClient(IDENTITY, PASSWORD + "!", private=271)
    wrong_session = server.begin(wrong.hello)
    return AuthenticationResult(
        session.verify(proof),
        not wrong_session.verify(wrong.respond(wrong_session.challenge)),
        proof,
    )


def solve_manual() -> AuthenticationResult:
    server = fixture_server(manual=True)
    client = SrpClient(IDENTITY, PASSWORD, private=271, manual=True)
    session = server.begin(client.hello)
    proof = client.respond(session.challenge)
    wrong = SrpClient(IDENTITY, PASSWORD + "!", private=271, manual=True)
    wrong_session = server.begin(wrong.hello)
    return AuthenticationResult(
        session.verify(proof),
        not wrong_session.verify(wrong.respond(wrong_session.challenge)),
        proof,
    )


def challenge36() -> bool:
    result = solve()
    return (
        result == solve_manual()
        and result.accepted
        and result.wrong_password_rejected
    )


def main() -> None:
    result = solve()
    print(f"Valid password accepted: {str(result.accepted).lower()}")
    print(f"Wrong password rejected: {str(result.wrong_password_rejected).lower()}")


if __name__ == "__main__":
    main()
