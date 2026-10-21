"""Decrypt CBC with a one-bit padding oracle, including false-positive checks."""

from base64 import b64decode
from collections.abc import Callable
from dataclasses import dataclass

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import (
    aes128_cbc_decrypt,
    aes128_cbc_decrypt_manual,
    aes128_cbc_encrypt,
    aes128_cbc_encrypt_manual,
)
from Python.Set2.Solution2_15 import pkcs7_unpad, pkcs7_unpad_manual

# The complete official list is injected below from the archived challenge.
MESSAGE_BASE64 = (
    "MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=",
    "MDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhJ3MgYXJlIHB1bXBpbic=",
    "MDAwMDAyUXVpY2sgdG8gdGhlIHBvaW50LCB0byB0aGUgcG9pbnQsIG5vIGZha2luZw==",
    "MDAwMDAzQ29va2luZyBNQydzIGxpa2UgYSBwb3VuZCBvZiBiYWNvbg==",
    "MDAwMDA0QnVybmluZyAnZW0sIGlmIHlvdSBhaW4ndCBxdWljayBhbmQgbmltYmxl",
    "MDAwMDA1SSBnbyBjcmF6eSB3aGVuIEkgaGVhciBhIGN5bWJhbA==",
    "MDAwMDA2QW5kIGEgaGlnaCBoYXQgd2l0aCBhIHNvdXBlZCB1cCB0ZW1wbw==",
    "MDAwMDA3SSdtIG9uIGEgcm9sbCwgaXQncyB0aW1lIHRvIGdvIHNvbG8=",
    "MDAwMDA4b2xsaW4nIGluIG15IGZpdmUgcG9pbnQgb2g=",
    "MDAwMDA5aXRoIG15IHJhZy10b3AgZG93biBzbyBteSBoYWlyIGNhbiBibG93",
)
MESSAGES = tuple(b64decode(line, validate=True) for line in MESSAGE_BASE64)
MESSAGES_MANUAL = tuple(decode_base64_manual(line) for line in MESSAGE_BASE64)


@dataclass(frozen=True)
class SealedMessage:
    iv: bytes
    ciphertext: bytes


class PaddingOracleService:
    """A fixed private key, fresh IV per issue, and one leaked validity bit."""

    def __init__(
        self,
        messages: tuple[bytes, ...] = MESSAGES,
        *,
        key: bytes | None = None,
        entropy: Entropy | None = None,
    ):
        if not messages:
            raise ValueError("Supply at least one message")
        self._entropy = entropy or SecureEntropy()
        self._key = self._entropy.bytes(16) if key is None else bytes(key)
        if len(self._key) != 16:
            raise ValueError("Use a 16-byte AES key")
        self._messages = tuple(bytes(message) for message in messages)

    def issue(self) -> SealedMessage:
        message = self._messages[self._entropy.below(len(self._messages))]
        iv = self._entropy.bytes(16)
        return SealedMessage(iv, aes128_cbc_encrypt(pkcs7_pad(message), self._key, iv))

    def issue_manual(self) -> SealedMessage:
        message = self._messages[self._entropy.below(len(self._messages))]
        iv = self._entropy.bytes(16)
        return SealedMessage(
            iv, aes128_cbc_encrypt_manual(pkcs7_pad_manual(message), self._key, iv)
        )

    def valid(self, ciphertext: bytes, iv: bytes) -> bool:
        try:
            pkcs7_unpad(aes128_cbc_decrypt(ciphertext, self._key, iv))
        except ValueError:
            return False
        return True

    def valid_manual(self, ciphertext: bytes, iv: bytes) -> bool:
        try:
            pkcs7_unpad_manual(aes128_cbc_decrypt_manual(ciphertext, self._key, iv))
        except ValueError:
            return False
        return True


class PaddingOracleAttacker:
    def __init__(self, valid: Callable[[bytes, bytes], bool], *, manual: bool = False):
        self._valid = valid
        self._manual = manual

    def recover(self, message: SealedMessage) -> bytes:
        if (
            len(message.iv) != 16
            or not message.ciphertext
            or len(message.ciphertext) % 16
        ):
            raise ValueError("Supply an IV and a nonempty complete CBC ciphertext")
        recovered = bytearray()
        previous = message.iv
        for start in range(0, len(message.ciphertext), 16):
            target = message.ciphertext[start : start + 16]
            intermediate = bytearray(16)
            for position in range(15, -1, -1):
                padding = 16 - position
                probe = bytearray(16)
                for index in range(position + 1, 16):
                    probe[index] = intermediate[index] ^ padding
                matches = []
                for value in range(256):
                    probe[position] = value
                    if not self._valid(target, bytes(probe)):
                        continue
                    if padding == 1:
                        # True 01 survives this change; a longer pad does not.
                        probe[14] ^= 1
                        confirmed = self._valid(target, bytes(probe))
                        probe[14] ^= 1
                        if not confirmed:
                            continue
                    matches.append(value ^ padding)
                if len(matches) != 1:
                    raise ValueError(
                        "Expected one confirmed byte from a stable padding oracle"
                    )
                intermediate[position] = matches[0]
            recovered.extend(a ^ b for a, b in zip(intermediate, previous, strict=True))
            previous = target
        unpad = pkcs7_unpad_manual if self._manual else pkcs7_unpad
        return unpad(bytes(recovered))


def solve() -> bytes:
    service = PaddingOracleService(entropy=FixtureEntropy(b"Padding oracle"))
    return PaddingOracleAttacker(service.valid).recover(service.issue())


def solve_manual() -> bytes:
    service = PaddingOracleService(
        MESSAGES_MANUAL, entropy=FixtureEntropy(b"Padding oracle")
    )
    return PaddingOracleAttacker(service.valid_manual, manual=True).recover(
        service.issue_manual()
    )


def challenge17() -> bool:
    return MESSAGES == MESSAGES_MANUAL and solve() in MESSAGES and (
        solve_manual() in MESSAGES_MANUAL
    )


def main() -> None:
    print(solve().decode("ascii"))


if __name__ == "__main__":
    main()
