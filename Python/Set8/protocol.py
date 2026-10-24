"""Protocol actors for attacks where invalid public elements cross a boundary."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest, digest

from Python.Set5.arithmetic import encode_integer_manual
from Python.Set5.sha256_manual import digest as sha256_manual
from Python.Set5.sha256_manual import hmac_digest as hmac_sha256_manual
from Python.Set8.elliptic_curve import Point, WeierstrassCurve

MESSAGE = b"crazy flamboyant for the rap enjoyment"


def encode_integer(value: int, *, manual: bool = False) -> bytes:
    if manual:
        return encode_integer_manual(value)
    if value < 0:
        raise ValueError("integer must be nonnegative")
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def encode_point(point: Point) -> bytes:
    if point is None:
        return b"\x00"
    width = max(1, (max(point).bit_length() + 7) // 8)
    return b"\x04" + point[0].to_bytes(width, "big") + point[1].to_bytes(width, "big")


def mac(secret: bytes, message: bytes = MESSAGE, *, manual: bool = False) -> bytes:
    """Authenticate a transcript with either manual or platform SHA-256/HMAC."""
    if manual:
        return hmac_sha256_manual(sha256_manual(secret), message)
    return digest(sha256(secret).digest(), message, "sha256")


@dataclass(frozen=True)
class AuthenticatedMessage:
    message: bytes
    tag: bytes


@dataclass(frozen=True)
class MultiplicativeVictim:
    secret: int
    prime: int

    def public_key(
        self, generator: int, *, power: Callable[[int, int, int], int] = pow
    ) -> int:
        return power(generator, self.secret, self.prime)

    def exchange(
        self,
        peer_public: int,
        *,
        power: Callable[[int, int, int], int] = pow,
        manual: bool = False,
    ) -> AuthenticatedMessage:
        shared = power(peer_public, self.secret, self.prime)
        return AuthenticatedMessage(
            MESSAGE, mac(encode_integer(shared, manual=manual), manual=manual)
        )


@dataclass(frozen=True)
class InvalidCurveVictim:
    """A deliberately vulnerable ECDH endpoint: peer points are not validated."""

    secret: int
    arithmetic_curve: WeierstrassCurve

    def exchange(self, peer_public: Point) -> AuthenticatedMessage:
        shared = self.arithmetic_curve.scale(peer_public, self.secret, validate=False)
        return AuthenticatedMessage(MESSAGE, mac(encode_point(shared)))


def tag_matches(
    packet: AuthenticatedMessage, secret: bytes, *, manual: bool = False
) -> bool:
    expected = mac(secret, packet.message, manual=manual)
    if not manual:
        return compare_digest(packet.tag, expected)
    if len(packet.tag) != len(expected):
        return False
    difference = 0
    for received, computed in zip(packet.tag, expected, strict=True):
        difference |= received ^ computed
    return difference == 0
