"""Recompute the published Challenge 65 affine-rejection receipt.

The source-shaped GHASH length equation is proved in Lean. This receipt pins
the remaining 32 tag rows and the actual authentication key for the fixed
fixture; the separate full-rank claim is still a host-computed result.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from Python.Set8.Solution8_64 import KEY, MESSAGE_BLOCKS, TAG_BITS, _map_for_tweak, variable_maps
from Python.Set8.Solution8_65 import attempt_length_extension, multiplication_map
from Python.Set8.binary_matrix import apply_rows
from Python.Set8.gcm import authentication_key, length_block
from Python.Set8.gf128 import block_to_field

RECEIPT = Path(__file__).resolve().parents[1] / "docs/benchmarks/gcm65-affine-rejection.json"
LEAN_PROOF = Path(__file__).resolve().parents[1] / "lean/GCM65AffineRejection.lean"


def verify_lean_literals(receipt: dict) -> None:
    source = LEAN_PROOF.read_text(encoding="utf-8")
    key_text = source.split("def officialAuthenticationKey", 1)[1].split(
        "def officialRemainingRows", 1
    )[0]
    rows_text = source.split("def officialRemainingRows", 1)[1].split("]", 1)[0]
    residual_text = source.split("theorem official_affine_residual", 1)[1]
    key = int(re.search(r"0x[0-9a-fA-F]+", key_text).group(), 16)
    rows = [int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", rows_text)]
    residual = int(re.search(r"0x[0-9a-fA-F]+", residual_text).group(), 16)
    assert key == int(receipt["authentication_key_hex"], 16)
    assert rows == [int(value, 16) for value in receipt["remaining_tag_rows_hex"]]
    assert residual == int(receipt["residual_hex"], 16)


def recompute() -> dict:
    attempt = attempt_length_extension()
    old = length_block(0, 16 * MESSAGE_BLOCKS - 8)
    new = length_block(0, 16 * MESSAGE_BLOCKS)
    delta = block_to_field(old) ^ block_to_field(new)
    changed = _map_for_tweak(variable_maps(), attempt.tweak)
    fixed = multiplication_map(delta)
    rows = tuple(left ^ right for left, right in zip(changed, fixed, strict=True))
    h = authentication_key(KEY)
    residual = apply_rows(rows[:TAG_BITS], h)
    assert attempt.forced_rows == 17
    assert attempt.affine_rank == 2176
    assert attempt.homogeneous_rank == 2176
    assert not attempt.accepted and residual != 0
    assert all(row == 0 for row in rows[:17])
    return {
        "fixture": "cryptopals-65-affine-length-extension",
        "variables": 2176,
        "forced_rows": attempt.forced_rows,
        "affine_rank": attempt.affine_rank,
        "homogeneous_rank": attempt.homogeneous_rank,
        "tweak_hex": f"{attempt.tweak:0544x}",
        "authentication_key_hex": f"{h:032x}",
        "length_delta_hex": f"{delta:032x}",
        "remaining_tag_rows_hex": [f"{row:032x}" for row in rows[17:TAG_BITS]],
        "residual_hex": f"{residual:08x}",
        "accepted": attempt.accepted,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the receipt")
    args = parser.parse_args()
    result = recompute()
    verify_lean_literals(result)
    if args.write:
        RECEIPT.parent.mkdir(parents=True, exist_ok=True)
        RECEIPT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    else:
        stored = json.loads(RECEIPT.read_text(encoding="utf-8"))
        if result != stored:
            raise AssertionError("the affine rejection receipt differs from the host")
    print(f"65: rank {result['affine_rank']}; residual {result['residual_hex']}; "
          f"accepted {result['accepted']}")


if __name__ == "__main__":
    main()
