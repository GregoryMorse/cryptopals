"""SHA-1 and a deliberately vulnerable secret-prefix MAC."""

from hmac import compare_digest

from Python.entropy import Entropy, SecureEntropy
from Python.Set4.hashes import (
    MD4,
    SHA1,
    HashSpec,
    md4_digest_manual,
    sha1_digest_manual,
)

MESSAGE = (
    b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
)
KEY = b"YELLOW SUBMARINE"
EXPECTED = "08cb9f974e3141954f5b09a648fac55f20427d57"


class SecretPrefixMacService:
    def __init__(
        self,
        spec: HashSpec = SHA1,
        *,
        key: bytes | None = None,
        entropy: Entropy | None = None,
    ):
        source = entropy or SecureEntropy()
        self._key = (
            bytes(key) if key is not None else source.bytes(8 + source.below(57))
        )
        self._spec = spec

    def sign(self, message: bytes) -> bytes:
        return self._spec.digest(self._key + message)

    def sign_manual(self, message: bytes) -> bytes:
        if self._spec is SHA1:
            return sha1_digest_manual(self._key + message)
        if self._spec is MD4:
            return md4_digest_manual(self._key + message)
        raise ValueError("Manual MAC requires the SHA-1 or MD4 specification")

    def verify_manual(self, message: bytes, signature: bytes) -> bool:
        expected = self.sign_manual(message)
        if len(expected) != len(signature):
            return False
        difference = 0
        for index in range(len(expected)):
            difference |= expected[index] ^ signature[index]
        return difference == 0

    def verify(self, message: bytes, signature: bytes) -> bool:
        return compare_digest(self.sign(message), signature)


def solve() -> bytes:
    return SecretPrefixMacService(key=KEY).sign(MESSAGE)


def challenge28() -> bool:
    service = SecretPrefixMacService(key=KEY)
    return (
        solve().hex() == EXPECTED
        and service.sign_manual(MESSAGE) == solve()
        and service.verify(MESSAGE, solve())
        and service.verify_manual(MESSAGE, solve())
        and not service.verify(MESSAGE + b"!", solve())
        and not service.verify_manual(MESSAGE + b"!", solve())
    )


def main() -> None:
    print(f"SHA-1 prefix MAC: {solve().hex()}")


if __name__ == "__main__":
    main()
