"""Wang's MD4 differential with Naito's corrected message modification."""

from dataclasses import dataclass
from functools import cache

from Python.reliability import retry_budget
from Python.Set4.hashes import MD4, md4_compress_manual, md4_digest_manual
from Python.Set7.md4_collision import (
    Md4Collision,
    apply_wang_differential,
    apply_wang_differential_manual,
    generate_collision,
)
from Python.Set7.md4_path_conditions import has_implemented_path

WANG_LEFT_WORDS = (
    "4d7a9c83 56cb927a b9d5a578 57a7a5ee de748a3c dcc366b3 b683a020 3b2a5d9f "
    "c69d71b3 f9e99198 d79f805e a63bb2e8 45dd8e31 97e31fe5 2794bf08 b9e8c3e9"
)
NAITO_RANDOM_WORDS = (
    "24ce9d37 de4dfca0 a3b88fc3 9c9f9e5c 92ee86ad a2c9e8b0 88f3a020 c5368a69 "
    "0e503cc8 0c2368f9 78ff57bf 21a1762a d018afb8 daa431e9 308bf382 806a18a1"
)
NAITO_LEFT_WORDS = (
    "368b9d37 7e2dfc60 b5b88fcb 0c8fbe56 01a6662d 9ecc3929 aa35aabf 887f929f "
    "2740a2c8 c8c12039 bbb401bd c1983331 e45e1f61 c150d565 ee27d04a f1dfec4c"
)
WANG_COMPRESSION_STATE = (0x5F5C1A0D, 0x71B36046, 0x1B5435DA, 0x9B0D807A)
NAITO_COMPRESSION_STATE = (0x23082A62, 0x358603C7, 0x76B33ED2, 0x95E220D9)


def _paper_words(text: str) -> bytes:
    words = text.split()
    if len(words) != 16:
        raise ValueError("Paper vector must contain sixteen words")
    return b"".join(int(word, 16).to_bytes(4, "little") for word in words)


def _paper_words_manual(text: str) -> bytes:
    words = text.split()
    if len(words) != 16:
        raise ValueError("Paper vector must contain sixteen words")
    output = bytearray(64)
    for index, word in enumerate(words):
        if len(word) != 8:
            raise ValueError("Paper words must have eight hex digits")
        value = 0
        for character in word:
            if "0" <= character <= "9":
                digit = ord(character) - ord("0")
            elif "a" <= character <= "f":
                digit = ord(character) - ord("a") + 10
            elif "A" <= character <= "F":
                digit = ord(character) - ord("A") + 10
            else:
                raise ValueError("Paper word contains non-hex text")
            value = (value << 4) | digit
        for offset in range(4):
            output[4 * index + offset] = (value >> (8 * offset)) & 255
    return bytes(output)


class _SingleBlockEntropy:
    def __init__(self, block: bytes):
        if len(block) != 64:
            raise ValueError("The paper's starting block must be 64 bytes")
        self._block = block
        self._used = False

    def bytes(self, count: int) -> bytes:
        if count != 64 or self._used:
            raise RuntimeError("The direct paper fixture supplies exactly one block")
        self._used = True
        return self._block

    def below(self, bound: int) -> int:
        raise RuntimeError("The direct paper fixture does not sample integers")


@dataclass(frozen=True)
class Md4Result:
    generated: Md4Collision
    wang_vector_digest: bytes
    naito_vector_digest: bytes
    wang_compression_state: tuple[int, ...]
    naito_compression_state: tuple[int, ...]
    wang_iid_attempts_128: int
    corrected_iid_attempts_128: int


def _solve(*, manual: bool) -> Md4Result:
    paper_words = _paper_words_manual if manual else _paper_words
    differential = apply_wang_differential_manual if manual else apply_wang_differential
    digest = md4_digest_manual if manual else MD4.digest
    compress = md4_compress_manual if manual else MD4.compress
    wang = paper_words(WANG_LEFT_WORDS)
    wang_partner = differential(wang)
    if digest(wang) != digest(wang_partner):
        raise ValueError("Wang paper collision vector does not verify")
    wang_state = compress(MD4.initial, wang)
    if wang_state != WANG_COMPRESSION_STATE:
        raise ValueError("Wang paper compression state does not match")

    naito = paper_words(NAITO_LEFT_WORDS)
    naito_partner = differential(naito)
    if digest(naito) != digest(naito_partner):
        raise ValueError("Naito paper collision vector does not verify")
    naito_state = compress(MD4.initial, naito)
    if naito_state != NAITO_COMPRESSION_STATE:
        raise ValueError("Naito paper compression state does not match")

    # Feed the report's published random block directly to the modifier.
    generated = generate_collision(
        _SingleBlockEntropy(paper_words(NAITO_RANDOM_WORDS)),
        max_attempts=1,
        manual_digest=manual,
    )
    return Md4Result(
        generated,
        digest(wang),
        digest(naito),
        wang_state,
        naito_state,
        retry_budget(1003, 1024),
        retry_budget(3, 4),
    )


@cache
def solve() -> Md4Result:
    return _solve(manual=False)


@cache
def solve_manual() -> Md4Result:
    return _solve(manual=True)


def challenge55() -> bool:
    result = solve()
    manual = solve_manual()
    return (
        result == manual
        and result.generated.left != result.generated.right
        and has_implemented_path(result.generated.left)
        and has_implemented_path(_paper_words_manual(NAITO_LEFT_WORDS))
        and apply_wang_differential(result.generated.left) == result.generated.right
        and apply_wang_differential_manual(result.generated.left)
        == result.generated.right
        and MD4.digest(result.generated.left)
        == MD4.digest(result.generated.right)
        == result.generated.digest
        and result.wang_compression_state == WANG_COMPRESSION_STATE
        and result.naito_compression_state == NAITO_COMPRESSION_STATE
        and result.wang_iid_attempts_128 == 4282
        and result.corrected_iid_attempts_128 == 309
    )


def main() -> None:
    result = solve()
    print(f"Generated MD4 collision in {result.generated.attempts} attempt(s)")
    print("Digest: " + result.generated.digest.hex())
    print(f"Wang 21/1024 IID budget: {result.wang_iid_attempts_128} attempts")
    print(f"Corrected 1/4 IID budget: {result.corrected_iid_attempts_128} attempts")


if __name__ == "__main__":
    main()
