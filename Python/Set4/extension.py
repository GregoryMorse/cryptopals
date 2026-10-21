"""Length extension receives a public digest and a Boolean verifier only."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from Python.Set4.hashes import (
    MD4,
    SHA1,
    HashSpec,
    glue_padding,
    glue_padding_manual,
    md4_resume_manual,
    sha1_resume_manual,
)


@dataclass(frozen=True)
class Forgery:
    message: bytes
    signature: bytes
    guessed_key_length: int


def forge_extension_manual(
    spec: HashSpec,
    message: bytes,
    signature: bytes,
    suffix: bytes,
    verify: Callable[[bytes, bytes], bool],
    *,
    key_lengths: Iterable[int] = range(129),
) -> Forgery:
    if spec not in (SHA1, MD4):
        raise ValueError("The manual continuation route requires SHA-1 or MD4")
    for guess in key_lengths:
        if guess < 0:
            raise ValueError("Key lengths must be nonnegative")
        count = guess + len(message)
        padding = glue_padding_manual(count, spec.byteorder)
        forged_message = message + padding + suffix
        resume = sha1_resume_manual if spec is SHA1 else md4_resume_manual
        forged_signature = resume(suffix, signature, count + len(padding))
        if verify(forged_message, forged_signature):
            return Forgery(forged_message, forged_signature, guess)
    raise ValueError("No key-length candidate produced an accepted extension")


def forge_extension(
    spec: HashSpec,
    message: bytes,
    signature: bytes,
    suffix: bytes,
    verify: Callable[[bytes, bytes], bool],
    *,
    key_lengths: Iterable[int] = range(129),
) -> Forgery:
    for guess in key_lengths:
        if guess < 0:
            raise ValueError("Key lengths must be nonnegative")
        count = guess + len(message)
        padding = glue_padding(count, spec.byteorder)
        forged_message = message + padding + suffix
        forged_signature = spec.resume(suffix, signature, count + len(padding))
        if verify(forged_message, forged_signature):
            return Forgery(forged_message, forged_signature, guess)
    raise ValueError("No key-length candidate produced an accepted extension")
