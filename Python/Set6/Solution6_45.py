"""Demonstrate why DSA domain parameters must be validated."""

from Python.Set5.arithmetic import invmod, modexp
from Python.Set6.dsa import (
    DsaParameters,
    DsaSignature,
    public_key,
    sign,
    sign_manual,
    standard_parameters,
    standard_parameters_manual,
    verify,
    verify_manual,
)

HELLO = b"Hello, world"
GOODBYE = b"Goodbye, world"
PRIVATE = 0x499E6554DA7AFD18096DF79F123E6BD17328FB15


def magic_signature(public: int, parameters: DsaParameters, z: int) -> DsaSignature:
    if not 0 < z < parameters.q:
        raise ValueError("Magic-signature exponent must be in 1..q-1")
    r = modexp(public, z, parameters.p) % parameters.q
    return DsaSignature(r, r * invmod(z, parameters.q) % parameters.q)


def solve() -> tuple[bool, bool, bool, bool]:
    standard = standard_parameters()
    zero = DsaParameters(standard.p, standard.q, 0)
    one = DsaParameters(standard.p, standard.q, standard.p + 1)
    public = public_key(standard, PRIVATE)
    zero_signature = sign(HELLO, zero, PRIVATE, nonce=7, strict=False)
    magic = magic_signature(public, one, 13)
    return (
        verify(HELLO, zero_signature, zero, public, strict=False),
        verify(GOODBYE, zero_signature, zero, public, strict=False),
        verify(HELLO, magic, one, public, strict=False),
        verify(GOODBYE, magic, one, public, strict=False),
    )


def solve_manual() -> tuple[bool, bool, bool, bool]:
    standard = standard_parameters_manual()
    zero = DsaParameters(standard.p, standard.q, 0)
    one = DsaParameters(standard.p, standard.q, standard.p + 1)
    public = public_key(standard, PRIVATE)
    zero_signature = sign_manual(HELLO, zero, PRIVATE, nonce=7, strict=False)
    magic = magic_signature(public, one, 13)
    return (
        verify_manual(HELLO, zero_signature, zero, public, strict=False),
        verify_manual(GOODBYE, zero_signature, zero, public, strict=False),
        verify_manual(HELLO, magic, one, public, strict=False),
        verify_manual(GOODBYE, magic, one, public, strict=False),
    )


def challenge45() -> bool:
    return solve() == solve_manual() == (True, True, True, True)


def main() -> None:
    zero_hello, zero_goodbye, magic_hello, magic_goodbye = solve()
    print(
        "g=0 signature verifies both messages: "
        + str(zero_hello and zero_goodbye).lower()
    )
    print(
        "g=p+1 magic signature verifies both messages: "
        + str(magic_hello and magic_goodbye).lower()
    )


if __name__ == "__main__":
    main()
