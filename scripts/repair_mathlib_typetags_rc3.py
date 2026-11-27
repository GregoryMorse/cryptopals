"""Apply the pinned Lean 4.35.0-rc3 Mathlib TypeTags alias correction.

The pinned Mathlib source names an anonymous instance in a deprecated alias,
but rc3 gives that instance a different generated name. The alias is unused
by the project and by the pinned Mathlib source tree. Remove those three
lines only, after checking the complete original source hash.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "lean/.lake/packages/mathlib/Mathlib/Algebra/Order/Hom/TypeTags.lean"
ORIGINAL_SHA256 = "b572cae14aa530b93c1aef3c50aad81848f71d229c278144b7e79ea25ac87222"
PATCHED_SHA256 = "6661fda60e85c3d21f28eb34e628443efd3009b7513341ef7c8250894416c423"
ALIAS = (
    b'@[deprecated (since := "2026-09-17")]\n'
    b"alias Multiplicative.instUniqueOrderdMonoidIso :=\n"
    b"  instUniqueOrderMonoidIsoMultiplicativeOfOrderAddMonoidIso\n"
)


def check(*, apply: bool = False) -> str:
    data = SOURCE.read_bytes()
    digest = sha256(data).hexdigest()
    if digest == PATCHED_SHA256:
        return "already patched"
    if digest != ORIGINAL_SHA256:
        raise ValueError(f"Unexpected Mathlib source SHA-256: {digest}")
    if data.count(ALIAS) != 1:
        raise ValueError("Pinned deprecated alias is missing or duplicated")
    patched = data.replace(ALIAS, b"")
    if sha256(patched).hexdigest() != PATCHED_SHA256:
        raise ValueError("Patched Mathlib source hash does not match the pin")
    if apply:
        SOURCE.write_bytes(patched)
        return "patched"
    return "patch required"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="apply the hash-checked correction")
    args = parser.parse_args()
    print(check(apply=args.apply))
