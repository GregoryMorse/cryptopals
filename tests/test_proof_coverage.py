"""Regression cases for the Lean theorem inventory used by the axiom gate."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from check_proof_coverage import THEOREM, without_comments  # noqa: E402


def test_lean_comment_does_not_create_a_fake_theorem() -> None:
    source = (ROOT / "lean/RC4EmpiricalGate.lean").read_text(encoding="utf-8")
    assert "controls" not in THEOREM.findall(without_comments(source))


def test_prime_suffixed_names_remain_distinct() -> None:
    source = (ROOT / "lean/SEAVeluSourceArrayHead.lean").read_text(
        encoding="utf-8"
    )
    names = THEOREM.findall(without_comments(source))
    assert "source_array_target_eq_polynomial_target" in names
    assert "source_array_target_eq_polynomial_target'" in names
