"""DSA with strict validation and an explicit vulnerable teaching mode."""

import json
from dataclasses import dataclass
from functools import cache
from hashlib import sha1

from Python.data import DATA
from Python.entropy import Entropy, SecureEntropy
from Python.reliability import OPERATION_RETRY_LIMIT
from Python.Set1.Solution1_1 import decode_hex_manual
from Python.Set4.hashes import sha1_digest_manual
from Python.Set5.arithmetic import (
    decode_integer_manual,
    invmod,
    modexp,
    random_below,
    random_below_manual,
)


@dataclass(frozen=True)
class DsaParameters:
    p: int
    q: int
    g: int

    def validate(self) -> None:
        if not 1 < self.q < self.p or (self.p - 1) % self.q or not 1 < self.g < self.p:
            raise ValueError("Invalid DSA domain parameters")
        if modexp(self.g, self.q, self.p) != 1:
            raise ValueError("Generator is outside the order-q subgroup")


@dataclass(frozen=True)
class DsaSignature:
    r: int
    s: int


@cache
def challenge_vectors() -> dict:
    return json.loads((DATA / "dsa-set6-vectors.json").read_text(encoding="utf-8"))


@cache
def standard_parameters() -> DsaParameters:
    vectors = challenge_vectors()
    return DsaParameters(
        int(vectors["p_hex"], 16),
        int(vectors["q_hex"], 16),
        int(vectors["g_hex"], 16),
    )


def hash_integer(message: bytes) -> int:
    return int.from_bytes(sha1(message).digest(), "big")


def public_key(parameters: DsaParameters, private: int) -> int:
    if not 0 < private < parameters.q:
        raise ValueError("DSA private key must be in 1..q-1")
    return modexp(parameters.g, private, parameters.p)


def sign(
    message: bytes,
    parameters: DsaParameters,
    private: int,
    *,
    nonce: int | None = None,
    entropy: Entropy | None = None,
    strict: bool = True,
) -> DsaSignature:
    if strict:
        parameters.validate()
    if not 0 < private < parameters.q:
        raise ValueError("Invalid DSA private key")
    source = entropy or SecureEntropy()
    for _ in range(OPERATION_RETRY_LIMIT):
        k = 1 + random_below(parameters.q - 1, source) if nonce is None else nonce
        if not 0 < k < parameters.q:
            raise ValueError("DSA nonce must be in 1..q-1")
        r = modexp(parameters.g, k, parameters.p) % parameters.q
        s = (
            invmod(k, parameters.q)
            * (hash_integer(message) + private * r)
            % parameters.q
        )
        if not strict or (r and s):
            return DsaSignature(r, s)
        if nonce is not None:
            raise ValueError("Nonce produced a degenerate DSA signature")
    raise RuntimeError("DSA signing exceeded its nonce retry budget")


def verify(
    message: bytes,
    signature: DsaSignature,
    parameters: DsaParameters,
    public: int,
    *,
    strict: bool = True,
) -> bool:
    if strict:
        try:
            parameters.validate()
        except ValueError:
            return False
        if (
            not 1 < public < parameters.p
            or modexp(public, parameters.q, parameters.p) != 1
            or not (0 < signature.r < parameters.q and 0 < signature.s < parameters.q)
        ):
            return False
    elif not 0 <= signature.r < parameters.q or not 0 < signature.s < parameters.q:
        return False
    try:
        w = invmod(signature.s, parameters.q)
    except ValueError:
        return False
    u1 = hash_integer(message) * w % parameters.q
    u2 = signature.r * w % parameters.q
    v = (
        modexp(parameters.g, u1, parameters.p)
        * modexp(public, u2, parameters.p)
        % parameters.p
    ) % parameters.q
    return v == signature.r


def recover_private_from_nonce(
    message_hash: int, signature: DsaSignature, nonce: int, q: int
) -> int:
    return (signature.s * nonce - message_hash) * invmod(signature.r, q) % q


def hash_integer_manual(message: bytes) -> int:
    return decode_integer_manual(sha1_digest_manual(message))


def sign_manual(
    message: bytes, parameters: DsaParameters, private: int, *,
    nonce: int | None = None, entropy: Entropy | None = None, strict: bool = True,
) -> DsaSignature:
    if strict:
        parameters.validate()
    if not 0 < private < parameters.q:
        raise ValueError("Invalid DSA private key")
    source = entropy or SecureEntropy()
    for _ in range(OPERATION_RETRY_LIMIT):
        k = (
            1 + random_below_manual(parameters.q - 1, source)
            if nonce is None else nonce
        )
        if not 0 < k < parameters.q:
            raise ValueError("DSA nonce must be in 1..q-1")
        r = modexp(parameters.g, k, parameters.p) % parameters.q
        s = (
            invmod(k, parameters.q)
            * (hash_integer_manual(message) + private * r) % parameters.q
        )
        if not strict or (r and s):
            return DsaSignature(r, s)
        if nonce is not None:
            raise ValueError("Nonce produced a degenerate DSA signature")
    raise RuntimeError("DSA signing exceeded its nonce retry budget")


def verify_manual(
    message: bytes, signature: DsaSignature, parameters: DsaParameters,
    public: int, *, strict: bool = True,
) -> bool:
    if strict:
        try:
            parameters.validate()
        except ValueError:
            return False
        if (not 1 < public < parameters.p
            or modexp(public, parameters.q, parameters.p) != 1
            or not (0 < signature.r < parameters.q and 0 < signature.s < parameters.q)):
            return False
    elif not 0 <= signature.r < parameters.q or not 0 < signature.s < parameters.q:
        return False
    try:
        inverse = invmod(signature.s, parameters.q)
    except ValueError:
        return False
    u1 = hash_integer_manual(message) * inverse % parameters.q
    u2 = signature.r * inverse % parameters.q
    v = (modexp(parameters.g, u1, parameters.p)
         * modexp(public, u2, parameters.p) % parameters.p) % parameters.q
    return v == signature.r


def hex_integer_manual(digits: str) -> int:
    if len(digits) & 1:
        digits = "0" + digits
    return decode_integer_manual(decode_hex_manual(digits))


@cache
def standard_parameters_manual() -> DsaParameters:
    vectors = challenge_vectors()
    return DsaParameters(*(hex_integer_manual(vectors[field])
        for field in ("p_hex", "q_hex", "g_hex")))
