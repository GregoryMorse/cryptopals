"""Normalize a fixed unknown prefix, then reuse the byte-at-a-time ECB attack."""

from dataclasses import dataclass

from Python.entropy import SecureEntropy
from Python.Set2.Solution2_12 import (
    DEFAULT_SECRET,
    DEFAULT_SECRET_MANUAL,
    ByteAtATimeAttacker,
    Encrypt,
    SuffixOracle,
    discover_block_size,
)


@dataclass(frozen=True)
class PrefixAlignment:
    prefix_length: int
    padding: int
    skip_blocks: int


def discover_prefix(encrypt: Encrypt, size: int) -> PrefixAlignment:
    if size < 1:
        raise ValueError("Block size must be positive")
    for padding in range(size):
        # Two differently-valued probes reject repeats in the fixed prefix/suffix.
        outputs = [
            encrypt(b"A" * padding + bytes([marker]) * (size * 3))
            for marker in (0x42, 0x43)
        ]
        blocks = [
            [data[i : i + size] for i in range(0, len(data), size)] for data in outputs
        ]
        for index in range(min(map(len, blocks)) - 2):
            triples = [row[index : index + 3] for row in blocks]
            if (
                all(triple[0] == triple[1] == triple[2] for triple in triples)
                and triples[0][0] != triples[1][0]
            ):
                prefix_length = index * size - padding
                if prefix_length >= 0:
                    return PrefixAlignment(prefix_length, padding, index)
    raise ValueError("No stable ECB prefix alignment found")


class PrefixedSuffixOracle(SuffixOracle):
    def __init__(
        self,
        secret: bytes = DEFAULT_SECRET,
        *,
        key: bytes | None = None,
        prefix: bytes | None = None,
    ):
        if prefix is None:
            entropy = SecureEntropy()
            prefix = entropy.bytes(entropy.below(256))
        super().__init__(secret, key=key, prefix=prefix)


class PrefixedByteAtATimeAttacker:
    def __init__(self, encrypt: Encrypt, *, manual: bool = False):
        self._encrypt = encrypt
        self._manual = manual

    def recover(self) -> bytes:
        size = discover_block_size(self._encrypt)
        alignment = discover_prefix(self._encrypt, size)

        def aligned(data: bytes) -> bytes:
            ciphertext = self._encrypt(b"A" * alignment.padding + data)
            return ciphertext[alignment.skip_blocks * size :]

        return ByteAtATimeAttacker(aligned, manual=self._manual).recover()


def solve() -> bytes:
    oracle = PrefixedSuffixOracle()
    return PrefixedByteAtATimeAttacker(oracle.encrypt).recover()


def solve_manual() -> bytes:
    oracle = PrefixedSuffixOracle(DEFAULT_SECRET_MANUAL)
    return PrefixedByteAtATimeAttacker(oracle.encrypt_manual, manual=True).recover()


def challenge14() -> bool:
    return solve() == DEFAULT_SECRET == DEFAULT_SECRET_MANUAL == solve_manual()


def main() -> None:
    print(solve().decode("ascii"), end="")


if __name__ == "__main__":
    main()
