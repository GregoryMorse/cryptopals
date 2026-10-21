"""Inspect 512-coordinate success blocks for the published fault fixture."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.elliptic_curve import WEIERSTRASS  # noqa: E402
from Python.Set8.Solution8_66 import (  # noqa: E402
    SECRET,
    SECRET_BITS,
    FaultOracle,
    _discriminating_branch,
    deterministic_fault,
)


def main() -> None:
    oracle = FaultOracle(SECRET, SECRET_BITS)
    bits = tuple(int(bit) for bit in f"{SECRET:0{SECRET_BITS}b}")
    empty_stages = []
    for stage in range(SECRET_BITS - 2):
        prefix = bits[: stage + 1]
        start = 2 + 512 * stage
        witness = None
        for x in range(start, start + 512):
            point = WEIERSTRASS.point_from_x(x)
            if point is None:
                continue
            targeted = _discriminating_branch(point, prefix, deterministic_fault)
            if targeted is not None and oracle.multiply(point):
                if 1 - targeted != bits[stage + 1]:
                    raise AssertionError(
                        "accepted no-fault branch inferred a wrong bit"
                    )
                witness = x
                break
        print(f"stage {stage:02d}: {witness}")
        if witness is None:
            empty_stages.append(stage)
    print(f"empty 512-coordinate blocks: {empty_stages}")


if __name__ == "__main__":
    main()
