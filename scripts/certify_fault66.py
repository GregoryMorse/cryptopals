"""Create or independently verify the official Challenge 66 probe receipt.

The receipt is for the published deterministic fixture only. Verification uses
the manual SHA-256 route and group scalar multiplication, independently of the
attack's prefix-advance and candidate-classification helpers.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.elliptic_curve import (  # noqa: E402
    BASE_POINT,
    FIELD,
    WEIERSTRASS,
    Point,
)
from Python.Set8.Solution8_66 import (  # noqa: E402
    FAULT_DENOMINATOR,
    MAX_CANDIDATE_X,
    SECRET,
    SECRET_BITS,
    FaultOracle,
    _discriminating_branch,
    deterministic_fault_manual,
    recover,
)

RECEIPT = ROOT / "docs/benchmarks/fault66-official-probes.json"
LEAN_PROOF = ROOT / "lean/Fault66BoundedScan.lean"
OFFICIAL_CERTIFICATE_CAP = 1 << 20


def lean_list(name: str) -> list[str]:
    """Check that the in-kernel receipt literals match the host receipt."""
    source = LEAN_PROOF.read_text(encoding="utf-8")
    body = source.split(f"def {name} : List ", 1)[1].split("[", 1)[1].split("]", 1)[0]
    return [item.strip() for item in body.split(",")]


def manual_oracle(point: Point, secret: int, bits: int) -> bool:
    accumulator = point
    for index in reversed(range(bits - 1)):
        if deterministic_fault_manual(accumulator, accumulator):
            return False
        accumulator = WEIERSTRASS.add(accumulator, accumulator)
        if secret >> index & 1:
            if deterministic_fault_manual(accumulator, point):
                return False
            accumulator = WEIERSTRASS.add(accumulator, point)
    return True


def generate() -> dict:
    oracle = FaultOracle(SECRET, SECRET_BITS)
    prefix = (1,)
    stages = []
    candidates = 0
    for x in range(2, OFFICIAL_CERTIFICATE_CAP + 1):
        if len(prefix) == SECRET_BITS - 1:
            break
        point = WEIERSTRASS.point_from_x(x % FIELD)
        if point is None:
            continue
        candidates += 1
        targeted = _discriminating_branch(point, prefix)
        if targeted is None or not oracle.multiply(point):
            continue
        bit = 1 - targeted
        stages.append({"x": x, "targeted": targeted, "bit": bit})
        prefix += (bit,)
    if len(prefix) != SECRET_BITS - 1:
        raise RuntimeError("official bounded search exhausted")
    return {
        "fixture": "cryptopals-66-artificial-sha256-fault",
        "secret_hex": f"{SECRET:x}",
        "bits": SECRET_BITS,
        "fault_denominator": FAULT_DENOMINATOR,
        "max_candidate_x": OFFICIAL_CERTIFICATE_CAP,
        "oracle_queries": oracle.queries,
        "curve_points_screened": candidates,
        "stages": stages,
    }


def verify(receipt: dict) -> None:
    assert receipt["fixture"] == "cryptopals-66-artificial-sha256-fault"
    assert receipt["secret_hex"] == f"{SECRET:x}"
    assert receipt["bits"] == SECRET_BITS
    assert receipt["fault_denominator"] == FAULT_DENOMINATOR
    assert receipt["max_candidate_x"] == OFFICIAL_CERTIFICATE_CAP
    assert receipt["max_candidate_x"] <= MAX_CANDIDATE_X
    stages = receipt["stages"]
    assert len(stages) == SECRET_BITS - 2
    assert [int(value) for value in lean_list("officialX")] == [
        stage["x"] for stage in stages
    ]
    assert lean_list("officialTargets") == [
        "true" if stage["targeted"] else "false" for stage in stages
    ]
    prefix = 1
    previous_x = 1
    for index, stage in enumerate(stages):
        x, targeted, bit = stage["x"], stage["targeted"], stage["bit"]
        assert previous_x < x <= receipt["max_candidate_x"]
        assert targeted in (0, 1) and bit == 1 - targeted
        point = WEIERSTRASS.point_from_x(x % FIELD)
        assert point is not None and WEIERSTRASS.contains(point)
        accumulator = WEIERSTRASS.scale(point, prefix)
        doubled = WEIERSTRASS.add(accumulator, accumulator)
        assert not deterministic_fault_manual(accumulator, accumulator)
        assert not deterministic_fault_manual(doubled, point)
        branches = (doubled, WEIERSTRASS.add(doubled, point))
        assert deterministic_fault_manual(branches[targeted], branches[targeted])
        assert not deterministic_fault_manual(branches[bit], branches[bit])
        assert manual_oracle(point, SECRET, SECRET_BITS)
        assert bit == (SECRET >> (SECRET_BITS - 2 - index) & 1)
        prefix = 2 * prefix + bit
        previous_x = x
    public = WEIERSTRASS.scale(BASE_POINT, SECRET)
    assert WEIERSTRASS.scale(BASE_POINT, 2 * prefix + (SECRET & 1)) == public
    assert WEIERSTRASS.scale(BASE_POINT, 2 * prefix + (1 - (SECRET & 1))) != public
    result = recover(
        FaultOracle(SECRET, SECRET_BITS),
        public,
        max_candidate_x=receipt["max_candidate_x"],
    )
    assert result.recovered == SECRET
    assert result.oracle_queries == receipt["oracle_queries"]
    assert result.candidate_points == receipt["curve_points_screened"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="regenerate the checked receipt"
    )
    arguments = parser.parse_args()
    if arguments.write:
        receipt = generate()
        RECEIPT.parent.mkdir(parents=True, exist_ok=True)
        RECEIPT.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    else:
        receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    verify(receipt)
    print(
        f"66: {len(receipt['stages'])} certified bit probes; "
        f"{receipt['oracle_queries']} source queries; "
        f"{receipt['curve_points_screened']} curve points screened"
    )


if __name__ == "__main__":
    main()
