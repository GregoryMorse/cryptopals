"""Reproduce and independently replay Challenge 62's exact LLL row trace.

The receipt records elementary integer row operations. Replaying it proves the
stated final rows follow from the stated source basis; separate Lean checks
can consume the same receipt without trusting either host's Gram--Schmidt
implementation. The transcript comparison optionally checks every C# step.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8 import Solution8_62 as challenge  # noqa: E402
from Python.Set8.lattice import (  # noqa: E402
    SizeReduction,
    Swap,
    is_lll_reduced,
    lll_reduce,
)

RECEIPT = ROOT / "docs/benchmarks/lll62-trace.json"


def fixture() -> dict[str, object]:
    signatures = tuple(
        challenge.sign(index) for index in range(challenge.SIGNATURE_COUNT)
    )
    initial = challenge.hidden_number_basis(signatures)
    steps: list[SizeReduction | Swap] = []
    reduced = lll_reduce(initial, trace=steps.append)
    witness = [-item.nonce for item in signatures] + [
        -challenge.PRIVATE_KEY,
        challenge.BASE_ORDER,
    ]
    if reduced[1] != witness or not is_lll_reduced(reduced):
        raise ArithmeticError("the LLL output lacks its certified reduced witness")
    return {
        "basis": [[str(value) for value in row] for row in initial],
        "steps": [
            ["R", step.row, step.previous, str(step.multiple)]
            if isinstance(step, SizeReduction)
            else ["S", step.row, 0, "0"]
            for step in steps
        ],
        "reduced": [[str(value) for value in row] for row in reduced],
        "witness_row": 1,
    }


def replay(receipt: dict[str, object]) -> list[list[int]]:
    basis = [[int(value) for value in row] for row in receipt["basis"]]
    size = len(basis)
    if size != 22 or any(len(row) != size for row in basis):
        raise ValueError("expected the exact 22 by 22 Challenge 62 basis")
    for kind, row, previous, encoded_multiple in receipt["steps"]:
        multiple = int(encoded_multiple)
        if kind == "R" and 0 <= previous < row < size and multiple:
            basis[row] = [
                value - multiple * older
                for value, older in zip(basis[row], basis[previous], strict=True)
            ]
        elif kind == "S" and 1 <= row < size and previous == multiple == 0:
            basis[row], basis[row - 1] = basis[row - 1], basis[row]
        else:
            raise ValueError("invalid LLL row-operation receipt")
    return basis


def verify(receipt: dict[str, object], csharp: Path | None = None) -> None:
    actual = fixture()
    if receipt != actual:
        raise AssertionError("stored receipt differs from the Python LLL run")
    if [[str(value) for value in row] for row in replay(receipt)] != receipt["reduced"]:
        raise AssertionError("independent row replay differs from the reduced basis")
    if csharp is not None:
        other = json.loads(csharp.read_text(encoding="utf-8-sig"))
        if other["steps"] != receipt["steps"] or other["reduced"] != receipt["reduced"]:
            raise AssertionError("C# LLL row trace or final basis differs from Python")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="refresh the pinned receipt"
    )
    parser.add_argument("--csharp", type=Path, help="compare a C# --lll62-trace report")
    args = parser.parse_args()
    if args.write:
        RECEIPT.parent.mkdir(parents=True, exist_ok=True)
        RECEIPT.write_text(
            json.dumps(fixture(), sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    verify(receipt, args.csharp)
    print(
        f"Challenge 62: {len(receipt['steps'])} exact row operations replayed; "
        f"witness at row {receipt['witness_row']}"
    )


if __name__ == "__main__":
    main()
