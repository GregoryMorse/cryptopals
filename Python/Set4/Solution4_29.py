"""Forge SHA-1(key || message) by resuming its public chaining state."""

from Python.Set4.extension import Forgery, forge_extension, forge_extension_manual
from Python.Set4.hashes import SHA1
from Python.Set4.Solution4_28 import KEY, MESSAGE, SecretPrefixMacService

SUFFIX = b";admin=true"


def solve() -> Forgery:
    service = SecretPrefixMacService(key=KEY)
    return forge_extension(SHA1, MESSAGE, service.sign(MESSAGE), SUFFIX, service.verify)


def solve_manual() -> Forgery:
    service = SecretPrefixMacService(key=KEY)
    return forge_extension_manual(
        SHA1, MESSAGE, service.sign_manual(MESSAGE), SUFFIX, service.verify_manual
    )


def challenge29() -> bool:
    result = solve()
    manual = solve_manual()
    return (
        result == manual
        and result.guessed_key_length == len(KEY)
        and result.message.endswith(SUFFIX)
        and SecretPrefixMacService(key=KEY).verify(result.message, result.signature)
    )


def main() -> None:
    result = solve()
    print(f"Guessed key length: {result.guessed_key_length}")
    print(f"Forged SHA-1 MAC: {result.signature.hex()}")


if __name__ == "__main__":
    main()
