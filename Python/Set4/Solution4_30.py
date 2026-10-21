"""The same extension attack against MD4, with little-endian state/length."""

from Python.Set4.extension import Forgery, forge_extension, forge_extension_manual
from Python.Set4.hashes import MD4
from Python.Set4.Solution4_28 import KEY, MESSAGE, SecretPrefixMacService
from Python.Set4.Solution4_29 import SUFFIX


def solve() -> Forgery:
    service = SecretPrefixMacService(MD4, key=KEY)
    return forge_extension(MD4, MESSAGE, service.sign(MESSAGE), SUFFIX, service.verify)


def solve_manual() -> Forgery:
    service = SecretPrefixMacService(MD4, key=KEY)
    return forge_extension_manual(
        MD4, MESSAGE, service.sign_manual(MESSAGE), SUFFIX, service.verify_manual
    )


def challenge30() -> bool:
    result = solve()
    manual = solve_manual()
    return (
        result == manual
        and result.guessed_key_length == len(KEY)
        and result.message.endswith(SUFFIX)
        and SecretPrefixMacService(MD4, key=KEY).verify(
            result.message, result.signature
        )
    )


def main() -> None:
    result = solve()
    print(f"Guessed key length: {result.guessed_key_length}")
    print(f"Forged MD4 MAC: {result.signature.hex()}")


if __name__ == "__main__":
    main()
