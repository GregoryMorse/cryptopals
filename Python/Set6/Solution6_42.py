"""Bleichenbacher's e=3 forgery against a prefix-only PKCS#1 signature parser."""

from hashlib import sha1

from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set4.hashes import sha1_digest_manual
from Python.Set5.arithmetic import decode_integer_manual, integer_root, modexp
from Python.Set5.Solution5_39 import RsaPublicKey
from Python.Set6.rsa import RsaKeyPair, fixture_key, fixture_key_manual

MESSAGE = b"hi mom"
SHA1_DIGEST_INFO = bytes.fromhex("3021300906052b0e03021a05000414")


def encoded_message(message: bytes, width: int) -> bytes:
    digest_info = SHA1_DIGEST_INFO + sha1(message).digest()
    padding = width - len(digest_info) - 3
    if padding < 8:
        raise ValueError("RSA modulus is too short for a strict signature block")
    return b"\x00\x01" + b"\xff" * padding + b"\x00" + digest_info


def encoded_message_manual(message: bytes, width: int) -> bytes:
    digest_info = decode_hex_manual("3021300906052b0e03021a05000414")
    digest_info += sha1_digest_manual(message)
    padding = width - len(digest_info) - 3
    if padding < 8:
        raise ValueError("RSA modulus is too short for a strict signature block")
    result = bytearray((0, 1))
    for _ in range(padding):
        result.append(0xFF)
    result.append(0)
    result.extend(digest_info)
    return bytes(result)


def sign(message: bytes, key: RsaKeyPair) -> int:
    return key.private_transform(
        int.from_bytes(encoded_message(message, key.width), "big")
    )


def sign_manual(message: bytes, key: RsaKeyPair) -> int:
    return key.private_transform_manual(
        decode_integer_manual(encoded_message_manual(message, key.width))
    )


def strict_verify(message: bytes, signature: int, public: RsaPublicKey) -> bool:
    if not 0 <= signature < public.modulus:
        return False
    width = (public.modulus.bit_length() + 7) // 8
    if width < len(SHA1_DIGEST_INFO) + 20 + 11:
        return False
    recovered = modexp(signature, public.exponent, public.modulus).to_bytes(
        width, "big"
    )
    return recovered == encoded_message(message, width)


def vulnerable_verify(message: bytes, signature: int, public: RsaPublicKey) -> bool:
    """Model the historical bug: accept a valid prefix and ignore all trailing bytes."""
    if not 0 <= signature < public.modulus:
        return False
    width = (public.modulus.bit_length() + 7) // 8
    recovered = modexp(signature, public.exponent, public.modulus).to_bytes(
        width, "big"
    )
    if not recovered.startswith(b"\x00\x01\xff"):
        return False
    separator = recovered.find(b"\x00", 3)
    if separator < 0 or any(byte != 0xFF for byte in recovered[2:separator]):
        return False
    expected = SHA1_DIGEST_INFO + sha1(message).digest()
    return recovered[separator + 1 :].startswith(expected)


def strict_verify_manual(message: bytes, signature: int, public: RsaPublicKey) -> bool:
    if not 0 <= signature < public.modulus:
        return False
    width = (public.modulus.bit_length() + 7) // 8
    if width < len(SHA1_DIGEST_INFO) + 20 + 11:
        return False
    recovered = modexp(signature, public.exponent, public.modulus)
    block = bytearray(width)
    for index in range(width - 1, -1, -1):
        block[index] = recovered & 0xFF
        recovered >>= 8
    return bytes(block) == encoded_message_manual(message, width)


def vulnerable_verify_manual(
    message: bytes, signature: int, public: RsaPublicKey
) -> bool:
    if not 0 <= signature < public.modulus:
        return False
    width = (public.modulus.bit_length() + 7) // 8
    recovered = modexp(signature, public.exponent, public.modulus)
    block = bytearray(width)
    for index in range(width - 1, -1, -1):
        block[index] = recovered & 0xFF
        recovered >>= 8
    if width < 3 or block[0] != 0 or block[1] != 1 or block[2] != 0xFF:
        return False
    separator = 3
    while separator < width and block[separator] == 0xFF:
        separator += 1
    if separator == width or block[separator] != 0:
        return False
    expected = decode_hex_manual("3021300906052b0e03021a05000414")
    expected += sha1_digest_manual(message)
    if separator + 1 + len(expected) > width:
        return False
    for index in range(len(expected)):
        if block[separator + 1 + index] != expected[index]:
            return False
    return True


def forge(message: bytes, public: RsaPublicKey) -> int:
    if public.exponent != 3:
        raise ValueError("This cube-root forgery requires e=3")
    width = (public.modulus.bit_length() + 7) // 8
    prefix = b"\x00\x01\xff\x00" + SHA1_DIGEST_INFO + sha1(message).digest()
    if len(prefix) >= width:
        raise ValueError("RSA modulus leaves no unchecked suffix")
    target = int.from_bytes(prefix + bytes(width - len(prefix)), "big")
    candidate = integer_root(target, 3)
    if candidate**3 < target:
        candidate += 1
    if candidate >= public.modulus or not vulnerable_verify(message, candidate, public):
        raise ValueError("Prefix geometry did not yield a forgery")
    return candidate


def forge_manual(message: bytes, public: RsaPublicKey) -> int:
    if public.exponent != 3:
        raise ValueError("This cube-root forgery requires e=3")
    width = (public.modulus.bit_length() + 7) // 8
    prefix = bytearray((0, 1, 0xFF, 0))
    prefix.extend(decode_hex_manual("3021300906052b0e03021a05000414"))
    prefix.extend(sha1_digest_manual(message))
    if len(prefix) >= width:
        raise ValueError("RSA modulus leaves no unchecked suffix")
    prefix.extend(bytes(width - len(prefix)))
    target = decode_integer_manual(prefix)
    candidate = integer_root(target, 3)
    if candidate * candidate * candidate < target:
        candidate += 1
    if candidate >= public.modulus or not vulnerable_verify_manual(
        message, candidate, public
    ):
        raise ValueError("Prefix geometry did not yield a forgery")
    return candidate


def solve() -> int:
    public = fixture_key(1024).public
    return forge(MESSAGE, public)


def solve_manual() -> int:
    return forge_manual(MESSAGE, fixture_key_manual(1024).public)


def challenge42() -> bool:
    public = fixture_key(1024).public
    forged = solve()
    manual = solve_manual()
    return (
        forged == manual
        and vulnerable_verify(MESSAGE, forged, public)
        and vulnerable_verify_manual(MESSAGE, manual, public)
        and not strict_verify(MESSAGE, forged, public)
        and not strict_verify_manual(MESSAGE, manual, public)
    )


def main() -> None:
    forged = solve()
    print(f"Forged e=3 signature: {forged:x}")
    print("Prefix-only verifier accepted: true")
    print("Strict verifier rejected: true")


if __name__ == "__main__":
    main()
