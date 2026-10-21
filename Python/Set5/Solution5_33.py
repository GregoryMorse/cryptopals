"""Diffie–Hellman with explicit square-and-multiply and private participants."""

from dataclasses import dataclass

from Python.entropy import Entropy, SecureEntropy
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import (
    aes128_cbc_decrypt,
    aes128_cbc_decrypt_manual,
    aes128_cbc_encrypt,
    aes128_cbc_encrypt_manual,
)
from Python.Set2.Solution2_15 import pkcs7_unpad, pkcs7_unpad_manual
from Python.Set4.hashes import SHA1, sha1_digest_manual
from Python.Set5.arithmetic import (
    encode_integer,
    encode_integer_manual,
    modexp,
    random_below,
    random_below_manual,
)

P = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024"
    "e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd"
    "3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec"
    "6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f"
    "24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361"
    "c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552"
    "bb9ed529077096966d670c354e4abc9804f1746c08ca237327"
    "ffffffffffffffff",
    16,
)
FRAME = b"Cryptopals echo\0"
LARGE_A = 0x123456789ABCDEF123456789ABCDEF
LARGE_B = 0xFEDCBA9876543210FEDCBA987654321


@dataclass(frozen=True)
class DhGroup:
    modulus: int = P
    generator: int = 2

    def __post_init__(self) -> None:
        if self.modulus <= 2 or not 0 <= self.generator <= self.modulus:
            raise ValueError("Use a modulus above two and a generator in 0..p")

    def validate(self) -> None:
        if not 1 < self.generator < self.modulus - 1:
            raise ValueError("Rejected degenerate negotiated generator")


DEFAULT_GROUP = DhGroup()


@dataclass(frozen=True)
class Packet:
    iv: bytes
    ciphertext: bytes


def session_key(secret: int) -> bytes:
    return SHA1.digest(encode_integer(secret))[:16]


def session_key_manual(secret: int) -> bytes:
    return sha1_digest_manual(encode_integer_manual(secret))[:16]


def seal_packet_manual(message: bytes, key: bytes, entropy: Entropy) -> Packet:
    iv = entropy.bytes(16)
    plaintext = pkcs7_pad_manual(FRAME + message)
    return Packet(iv, aes128_cbc_encrypt_manual(plaintext, key, iv))


def open_packet_manual(packet: Packet, key: bytes) -> bytes:
    raw = aes128_cbc_decrypt_manual(packet.ciphertext, key, packet.iv)
    plaintext = pkcs7_unpad_manual(raw)
    if plaintext[: len(FRAME)] != FRAME:
        raise ValueError("Invalid public echo-protocol frame")
    return plaintext[len(FRAME) :]


def seal_packet(message: bytes, key: bytes, entropy: Entropy) -> Packet:
    iv = entropy.bytes(16)
    return Packet(iv, aes128_cbc_encrypt(pkcs7_pad(FRAME + message), key, iv))


def open_packet(packet: Packet, key: bytes) -> bytes:
    plaintext = pkcs7_unpad(aes128_cbc_decrypt(packet.ciphertext, key, packet.iv))
    if not plaintext.startswith(FRAME):
        raise ValueError("Invalid public echo-protocol frame")
    return plaintext[len(FRAME) :]


class DhParticipant:
    """Private exponent and derived key never leave this protocol participant."""

    def __init__(
        self,
        group: DhGroup = DEFAULT_GROUP,
        *,
        private: int | None = None,
        entropy: Entropy | None = None,
        hardened: bool = False,
        manual: bool = False,
    ):
        self.group, self._entropy, self._hardened, self._manual = (
            group,
            entropy or SecureEntropy(),
            hardened,
            manual,
        )
        if hardened:
            group.validate()
        self._private = (
            1 + (random_below_manual if manual else random_below)(
                group.modulus - 1, self._entropy
            )
            if private is None
            else private
        )
        if not 1 <= self._private < group.modulus:
            raise ValueError("Protocol exponents must be in 1..p-1")
        self.public = modexp(group.generator, self._private, group.modulus)
        self._key: bytes | None = None

    def accept_peer(self, public: int) -> None:
        if self._key is not None:
            raise ValueError("This participant already completed its handshake")
        if public < 0 or (self._hardened and not 1 < public < self.group.modulus - 1):
            raise ValueError("Rejected peer public value")
        derive = session_key_manual if self._manual else session_key
        self._key = derive(modexp(public, self._private, self.group.modulus))

    def seal(self, message: bytes) -> Packet:
        if self._key is None:
            raise ValueError("Complete the handshake before sending")
        seal = seal_packet_manual if self._manual else seal_packet
        return seal(message, self._key, self._entropy)

    def open(self, packet: Packet) -> bytes:
        if self._key is None:
            raise ValueError("Complete the handshake before receiving")
        open_message = open_packet_manual if self._manual else open_packet
        return open_message(packet, self._key)


def shared_secret(group: DhGroup, a: int, b: int) -> tuple[int, int, int]:
    if a < 0 or b < 0:
        raise ValueError("Exponents must be nonnegative")
    alice, bob = (
        modexp(group.generator, a, group.modulus),
        modexp(group.generator, b, group.modulus),
    )
    first = modexp(bob, a, group.modulus)
    if first != modexp(alice, b, group.modulus):
        raise ValueError("Diffie–Hellman agreement failed")
    return alice, bob, first


def solve() -> tuple[int, int]:
    return shared_secret(DhGroup(37, 5), 17, 29)[2], shared_secret(
        DEFAULT_GROUP, LARGE_A, LARGE_B
    )[2]


def challenge33() -> bool:
    small, large = solve()
    return (
        small == pow(5, 17 * 29, 37)
        and large == pow(2, LARGE_A * LARGE_B, P)
        and session_key_manual(large) == session_key(large)
    )


def main() -> None:
    small, large = solve()
    print(f"Small-group shared secret: {small}")
    print(f"1536-bit group shared secret: {large:x}")


if __name__ == "__main__":
    main()
