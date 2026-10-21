"""Challenge 62: recover an ECDSA key from twenty 8-bit-biased nonces."""

from dataclasses import dataclass
from hashlib import sha256

from Python.Set5.sha256_manual import digest as sha256_manual
from Python.Set8.elliptic_curve import BASE_ORDER, BASE_POINT, WEIERSTRASS, Point
from Python.Set8.lattice import is_lll_reduced, lll_reduce
from Python.Set8.number_theory import inverse
from Python.Set8.Solution8_61 import ecdsa_verify

KNOWN_BITS = 8
SCALE = 1 << KNOWN_BITS
SIGNATURE_COUNT = 20
PRIVATE_KEY = 1234567890123456789012345678901234567


@dataclass(frozen=True)
class BiasedSignature:
    message_hash: int
    r: int
    s: int
    nonce: int


def biased_nonce(index: int, *, manual: bool = False) -> int:
    input_bytes = b"Cryptopals 62 fixture\0" + index.to_bytes(4, "big")
    material = sha256_manual(input_bytes) if manual else sha256(input_bytes).digest()
    nonce = (int.from_bytes(material, "big") % BASE_ORDER) & -SCALE
    return nonce or SCALE


def sign(
    index: int, secret: int = PRIVATE_KEY, *, manual: bool = False
) -> BiasedSignature:
    message = f"biased ECDSA sample {index}".encode()
    digest = sha256_manual(message) if manual else sha256(message).digest()
    hashed = int.from_bytes(digest, "big") % BASE_ORDER
    nonce = biased_nonce(index, manual=manual)
    point = WEIERSTRASS.scale(BASE_POINT, nonce)
    if point is None:
        raise ArithmeticError("biased nonce produced infinity")
    r = point[0] % BASE_ORDER
    s = (hashed + secret * r) * inverse(nonce, BASE_ORDER) % BASE_ORDER
    if not r or not s:
        raise ArithmeticError("degenerate signature fixture")
    return BiasedSignature(hashed, r, s, nonce)


def hidden_number_basis(signatures: tuple[BiasedSignature, ...]) -> list[list[int]]:
    """Build the challenge's rational basis, uniformly scaled by 2^l."""
    count = len(signatures)
    if count < 2:
        raise ValueError("at least two signatures are required")
    basis = []
    for index in range(count):
        row = [0] * (count + 2)
        row[index] = BASE_ORDER * SCALE
        basis.append(row)
    t_values, u_values = [], []
    for signature in signatures:
        denominator = signature.s * SCALE % BASE_ORDER
        t_values.append(signature.r * inverse(denominator, BASE_ORDER) % BASE_ORDER)
        u_values.append(
            signature.message_hash * inverse(-denominator, BASE_ORDER) % BASE_ORDER
        )
    basis.append([*(value * SCALE for value in t_values), 1, 0])
    basis.append([*(value * SCALE for value in u_values), 0, BASE_ORDER])
    return basis


def extract_private_key(reduced: list[list[int]], public: Point) -> int:
    for vector in reduced:
        if abs(vector[-1]) != BASE_ORDER:
            continue
        candidate = (-vector[-2] if vector[-1] > 0 else vector[-2]) % BASE_ORDER
        if WEIERSTRASS.scale(BASE_POINT, candidate) == public:
            return candidate
    raise RuntimeError("reduced basis did not expose the ECDSA private key")


@dataclass(frozen=True)
class LatticeAttackResult:
    recovered: int
    secret: int
    signatures: tuple[BiasedSignature, ...]
    reduced_basis: tuple[tuple[int, ...], ...]


def solve(*, manual: bool = False) -> LatticeAttackResult:
    signatures = tuple(sign(index, manual=manual) for index in range(SIGNATURE_COUNT))
    public = WEIERSTRASS.scale(BASE_POINT, PRIVATE_KEY)
    if not all(
        ecdsa_verify(item.message_hash, (item.r, item.s), public, BASE_POINT)
        for item in signatures
    ):
        raise ArithmeticError("signature fixture failed verification")
    reduced = lll_reduce(hidden_number_basis(signatures), manual=manual)
    if not is_lll_reduced(reduced, manual=manual):
        raise ArithmeticError("LLL postcondition failed")
    recovered = extract_private_key(reduced, public)
    return LatticeAttackResult(
        recovered,
        PRIVATE_KEY,
        signatures,
        tuple(tuple(row) for row in reduced),
    )


def challenge62() -> bool:
    result = solve()
    manual = solve(manual=True)
    witness = tuple(
        [-signature.nonce for signature in result.signatures]
        + [-result.secret, BASE_ORDER]
    )
    return (
        result == manual
        and result.recovered == result.secret
        and all(signature.nonce % SCALE == 0 for signature in result.signatures)
        and witness in result.reduced_basis
    )


def main() -> None:
    result = solve()
    print(f"Recovered ECDSA private key: {result.recovered}")
    print(f"Signatures used: {len(result.signatures)}; known low bits: {KNOWN_BITS}")


if __name__ == "__main__":
    main()
