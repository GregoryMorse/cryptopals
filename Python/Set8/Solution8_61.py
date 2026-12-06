"""Challenge 61: choose new ECDSA and RSA keys for existing signatures."""

from dataclasses import dataclass
from hashlib import sha1
from math import gcd, lcm, prod

from Python.Set4.hashes import sha1_digest_manual
from Python.Set5.arithmetic import is_probable_prime
from Python.Set8.elliptic_curve import (
    BASE_ORDER,
    BASE_POINT,
    WEIERSTRASS,
    Point,
)
from Python.Set8.number_theory import (
    crt,
    gcd_manual,
    inverse,
    is_prime_trial,
    pohlig_hellman_squarefree,
    pow_mod_manual,
)
from Python.Set8.protocol import MESSAGE

ECDSA_SECRET = 19088743
ECDSA_NONCE = 20987654321
EVE_SECRET = 1193046

ALICE_P = 252919978488117916147778994275562072491
ALICE_Q = 212353757101997844028225694411779588517
RSA_E = 3
EVE_P = 256506591665354626269327547665898509323
EVE_Q = 282840698749570181558994025078942162439
EVE_P_FACTORS = (2, 5077, 185971, 162989, 50873, 28661, 182009, 83117, 37783)
EVE_Q_FACTORS = (2, 120551, 37199, 70879, 15329, 77137, 1327, 92987, 74377, 41)


def message_hash(*, manual: bool = False) -> int:
    digest = sha1_digest_manual(MESSAGE) if manual else sha1(MESSAGE).digest()
    return int.from_bytes(digest, "big")


def ecdsa_sign(message: int, secret: int, nonce: int) -> tuple[int, int]:
    if not 1 <= nonce < BASE_ORDER:
        raise ValueError("ECDSA nonce is outside the subgroup")
    point = WEIERSTRASS.scale(BASE_POINT, nonce)
    if point is None:
        raise ArithmeticError("nonce produced infinity")
    r = point[0] % BASE_ORDER
    s = (message + secret * r) * inverse(nonce, BASE_ORDER) % BASE_ORDER
    if not r or not s:
        raise ArithmeticError("degenerate ECDSA signature")
    return r, s


def ecdsa_verify(
    message: int, signature: tuple[int, int], public: Point, base: Point
) -> bool:
    r, s = signature
    if (
        public is None
        or base is None
        or not (1 <= r < BASE_ORDER and 1 <= s < BASE_ORDER)
    ):
        return False
    if not WEIERSTRASS.contains(public) or not WEIERSTRASS.contains(base):
        return False
    if (
        WEIERSTRASS.scale(public, BASE_ORDER, validate=False) is not None
        or WEIERSTRASS.scale(base, BASE_ORDER, validate=False) is not None
    ):
        return False
    inverse_s = inverse(s, BASE_ORDER)
    result = WEIERSTRASS.add(
        WEIERSTRASS.scale(base, message * inverse_s % BASE_ORDER),
        WEIERSTRASS.scale(public, r * inverse_s % BASE_ORDER),
    )
    return result is not None and result[0] % BASE_ORDER == r


def duplicate_ecdsa_key(
    message: int, signature: tuple[int, int], public: Point, chosen_secret: int
) -> tuple[Point, Point]:
    if not 1 <= chosen_secret < BASE_ORDER:
        raise ValueError("chosen ECDSA secret is outside the subgroup")
    if not ecdsa_verify(message, signature, public, BASE_POINT):
        raise ValueError("original ECDSA signature or public domain is invalid")
    r, s = signature
    inverse_s = inverse(s, BASE_ORDER)
    u1, u2 = message * inverse_s % BASE_ORDER, r * inverse_s % BASE_ORDER
    signing_point = WEIERSTRASS.add(
        WEIERSTRASS.scale(BASE_POINT, u1), WEIERSTRASS.scale(public, u2)
    )
    coefficient = (u1 + u2 * chosen_secret) % BASE_ORDER
    if signing_point is None or coefficient == 0:
        raise ValueError("chosen secret creates a degenerate domain")
    forged_base = WEIERSTRASS.scale(signing_point, inverse(coefficient, BASE_ORDER))
    forged_public = WEIERSTRASS.scale(forged_base, chosen_secret)
    return forged_base, forged_public


@dataclass(frozen=True)
class RsaDuplicateKey:
    exponent: int
    modulus: int
    private_exponent: int
    residue_p: int
    residue_q: int


def _valid_rsa_factor_table(prime: int, factors: tuple[int, ...]) -> bool:
    return prod(factors) == prime - 1 and all(
        is_prime_trial(factor) and is_probable_prime(factor, manual=True)
        for factor in factors
    )


def duplicate_rsa_key(
    message: int, signature: int, *, manual: bool = False
) -> RsaDuplicateKey:
    power = pow_mod_manual if manual else pow
    for prime, factors in ((EVE_P, EVE_P_FACTORS), (EVE_Q, EVE_Q_FACTORS)):
        if not _valid_rsa_factor_table(prime, factors):
            raise ValueError("RSA subgroup factor table is incomplete or composite")
        if not all(
            power(signature, (prime - 1) // factor, prime) != 1 for factor in factors
        ):
            raise ValueError("signature is not primitive for the selected modulus")
        if not all(
            power(message, (prime - 1) // factor, prime) != 1 for factor in factors
        ):
            raise ValueError("message is not primitive for the selected modulus")
    ep = pohlig_hellman_squarefree(
        signature, message, EVE_P, EVE_P_FACTORS, manual=manual
    )
    eq = pohlig_hellman_squarefree(
        signature, message, EVE_Q, EVE_Q_FACTORS, manual=manual
    )
    exponent, period = crt((ep, eq), (EVE_P - 1, EVE_Q - 1), manual=manual)
    expected_period = (
        (EVE_P - 1) // gcd_manual(EVE_P - 1, EVE_Q - 1) * (EVE_Q - 1)
        if manual
        else lcm(EVE_P - 1, EVE_Q - 1)
    )
    exponent_gcd = gcd_manual(exponent, period) if manual else gcd(exponent, period)
    if period != expected_period or exponent_gcd != 1:
        raise ArithmeticError("new RSA exponent is not invertible modulo lambda(N)")
    private = inverse(exponent, period)
    modulus = EVE_P * EVE_Q
    if power(signature, exponent, modulus) != message:
        raise ArithmeticError("constructed RSA public key does not verify")
    return RsaDuplicateKey(exponent, modulus, private, ep, eq)


@dataclass(frozen=True)
class DuplicateSignatureResult:
    signature: tuple[int, int]
    original_public: Point
    forged_base: Point
    forged_public: Point
    rsa_signature: int
    original_rsa_modulus: int
    forged_rsa: RsaDuplicateKey


def solve(*, manual: bool = False) -> DuplicateSignatureResult:
    hashed = message_hash(manual=manual)
    power = pow_mod_manual if manual else pow
    original_public = WEIERSTRASS.scale(BASE_POINT, ECDSA_SECRET)
    signature = ecdsa_sign(hashed, ECDSA_SECRET, ECDSA_NONCE)
    forged_base, forged_public = duplicate_ecdsa_key(
        hashed, signature, original_public, EVE_SECRET
    )
    if not ecdsa_verify(hashed, signature, original_public, BASE_POINT):
        raise ArithmeticError("original ECDSA signature failed")
    if not ecdsa_verify(hashed, signature, forged_public, forged_base):
        raise ArithmeticError("duplicate ECDSA key failed")

    original_modulus = ALICE_P * ALICE_Q
    phi = (ALICE_P - 1) * (ALICE_Q - 1)
    private = inverse(RSA_E, phi)
    rsa_signature = power(hashed, private, original_modulus)
    if power(rsa_signature, RSA_E, original_modulus) != hashed:
        raise ArithmeticError("original RSA signature failed")
    forged_rsa = duplicate_rsa_key(hashed, rsa_signature, manual=manual)
    return DuplicateSignatureResult(
        signature,
        original_public,
        forged_base,
        forged_public,
        rsa_signature,
        original_modulus,
        forged_rsa,
    )


def challenge61() -> bool:
    result = solve()
    hashed = message_hash()
    # The same literals are independently certified in ConcreteDuplicateECDSA61
    # and ConcreteDuplicateRSA61; recovery above does not use them.
    certified_fixture = (
        hashed == 550901829308655243018962463833083997855370562535
        and result.signature
        == (
            18823971629908986161849888554206391952,
            22743746501825910843330874883473695457,
        )
        and result.forged_base
        == WEIERSTRASS.scale(BASE_POINT, 11204145608287450442926311607976434335)
        and result.forged_public
        == WEIERSTRASS.scale(BASE_POINT, 9119468887329204108210470979343420517)
        and result.rsa_signature
        == 11118067146162198301837124888637374440239103184733190444552053483998549863705
        and result.forged_rsa
        == RsaDuplicateKey(
            exponent=34038530502615220067101274431119002627959477714949081200026548804681257521443,
            modulus=72550503620499577397224350348635430442873308963504652262102670498864221918797,
            private_exponent=8291194931303435497405987757975604776300689393345674371732329921360867029295,
            residue_p=24403362675843152154052507037390991977,
            residue_q=158975631133567689259057621831224713623,
        )
    )
    return (
        certified_fixture
        and result == solve(manual=True)
        and hashed == message_hash(manual=True)
        and result.original_public != result.forged_public
        and result.forged_base != BASE_POINT
        and ecdsa_verify(hashed, result.signature, result.original_public, BASE_POINT)
        and ecdsa_verify(
            hashed, result.signature, result.forged_public, result.forged_base
        )
        and result.forged_rsa.modulus > result.original_rsa_modulus
        and pow(
            result.rsa_signature,
            result.forged_rsa.exponent,
            result.forged_rsa.modulus,
        )
        == hashed
        and result.forged_rsa.exponent != RSA_E
    )


def main() -> None:
    result = solve()
    print(
        "ECDSA signature verifies under two distinct public domains: "
        f"{result.signature}"
    )
    print(f"Forged RSA public exponent: {result.forged_rsa.exponent}")
    print(f"Forged RSA modulus: {result.forged_rsa.modulus}")


if __name__ == "__main__":
    main()
