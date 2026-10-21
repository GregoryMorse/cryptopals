"""Forge an admin profile using two encryption queries and an ECB block splice."""

from collections.abc import Callable
from dataclasses import dataclass

from Python.entropy import SecureEntropy
from Python.Set1.aes128_manual import (
    decrypt_ecb as aes128_ecb_decrypt_manual,
)
from Python.Set1.aes128_manual import (
    encrypt_ecb as aes128_ecb_encrypt_manual,
)
from Python.Set1.Solution1_7 import aes128_ecb_decrypt, aes128_ecb_encrypt
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_15 import pkcs7_unpad, pkcs7_unpad_manual


def parse_cookie(encoded: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for field in encoded.split("&"):
        pair = field.split("=")
        if len(pair) != 2 or not pair[0] or pair[0] in fields:
            raise ValueError(
                "Cookie fields require unique nonempty keys and one equals sign"
            )
        fields[pair[0]] = pair[1]
    return fields


def profile_for(email: str) -> str:
    safe = email.replace("&", "").replace("=", "")
    return f"email={safe}&uid=10&role=user"


@dataclass(frozen=True)
class Profile:
    email: str
    uid: int
    role: str


class ProfileService:
    def __init__(self, *, key: bytes | None = None):
        self._key = SecureEntropy().bytes(16) if key is None else bytes(key)
        if len(self._key) != 16:
            raise ValueError("Use a 16-byte AES key")

    def encrypt(self, email: str) -> bytes:
        return aes128_ecb_encrypt(
            pkcs7_pad(profile_for(email).encode("utf-8")), self._key
        )

    def encrypt_manual(self, email: str) -> bytes:
        return aes128_ecb_encrypt_manual(
            pkcs7_pad_manual(profile_for(email).encode("utf-8")), self._key
        )

    def decrypt(self, ciphertext: bytes) -> Profile:
        raw = pkcs7_unpad(aes128_ecb_decrypt(ciphertext, self._key))
        return self._decode_profile(raw)

    def decrypt_manual(self, ciphertext: bytes) -> Profile:
        raw = pkcs7_unpad_manual(aes128_ecb_decrypt_manual(ciphertext, self._key))
        return self._decode_profile(raw)

    @staticmethod
    def _decode_profile(raw: bytes) -> Profile:
        fields = parse_cookie(raw.decode("utf-8"))
        if (
            set(fields) != {"email", "uid", "role"}
            or not fields["uid"].isascii()
            or not fields["uid"].isdigit()
        ):
            raise ValueError("Invalid profile schema")
        uid = int(fields["uid"])
        if uid > 2**31 - 1:
            raise ValueError("Profile UID must fit a nonnegative 32-bit integer")
        return Profile(fields["email"], uid, fields["role"])


def forge_admin(encrypt: Callable[[str], bytes], *, manual: bool = False) -> bytes:
    # 6-byte "email=" + 10 As puts padded "admin" in its own block.
    padded = pkcs7_pad_manual(b"admin") if manual else pkcs7_pad(b"admin")
    admin_email = "A" * 10 + padded.decode("ascii")
    admin_block = encrypt(admin_email)[16:32]
    # 6 + 13 + 13-byte "&uid=10&role=" puts the role at offset 32.
    ordinary = encrypt("A" * 13)
    if len(admin_block) != 16 or len(ordinary) < 48:
        raise ValueError("Unexpected profile oracle layout")
    return ordinary[:32] + admin_block


def solve() -> Profile:
    service = ProfileService()
    return service.decrypt(forge_admin(service.encrypt))


def solve_manual() -> Profile:
    service = ProfileService()
    return service.decrypt_manual(forge_admin(service.encrypt_manual, manual=True))


def challenge13() -> bool:
    return (
        parse_cookie("foo=bar&baz=qux&zap=zazzle")
        == {"foo": "bar", "baz": "qux", "zap": "zazzle"}
        and profile_for("foo@bar.com") == "email=foo@bar.com&uid=10&role=user"
        and solve() == Profile("A" * 13, 10, "admin")
        and solve_manual() == Profile("A" * 13, 10, "admin")
    )


def main() -> None:
    result = solve()
    print(f"email={result.email}&uid={result.uid}&role={result.role}")


if __name__ == "__main__":
    main()
