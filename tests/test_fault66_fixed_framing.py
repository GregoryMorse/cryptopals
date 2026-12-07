"""Check the Lean-framed alternate fault route across both host languages."""

from pathlib import Path
import subprocess

import pytest

from Python.Set8.elliptic_curve import BASE_POINT
from Python.Set8.elliptic_curve import WEIERSTRASS
from Python.Set8.Solution8_66 import (
    FaultOracle,
    deterministic_fault_fixed,
    deterministic_fault_fixed_manual,
    encode_fault_pair_fixed,
    recover,
)


def test_fixed_framing_is_distinct_and_bounded() -> None:
    first = encode_fault_pair_fixed((1, 0), (4, 256))
    second = encode_fault_pair_fixed((256, 4), (1, 0))
    assert first != second
    assert len(first) == len(second) == 66
    assert encode_fault_pair_fixed(None, BASE_POINT)[:33] == bytes(33)
    for pair in ((None, BASE_POINT), (BASE_POINT, BASE_POINT)):
        assert deterministic_fault_fixed(*pair) == deterministic_fault_fixed_manual(*pair)
    with pytest.raises(ValueError, match="128 bits"):
        encode_fault_pair_fixed((1 << 128, 0), BASE_POINT)


def test_fixed_framing_matches_csharp() -> None:
    root = Path(__file__).resolve().parents[1]
    project = root / "CSharp" / "Cryptopals.Education.csproj"
    subprocess.run(
        ["dotnet", "build", str(project), "-c", "Release", "--no-restore"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    binary = root / "CSharp" / "bin" / "Release" / "net10.0" / "Cryptopals.Education.dll"
    actual = subprocess.run(
        ["dotnet", str(binary), "--fault66-fixed-framing"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    pairs = ((None, BASE_POINT), (BASE_POINT, BASE_POINT))
    expected = [encode_fault_pair_fixed(*pair).hex() for pair in pairs]
    for pair in pairs:
        expected.extend(
            [
                str(deterministic_fault_fixed(*pair)).lower(),
                str(deterministic_fault_fixed_manual(*pair)).lower(),
            ]
        )
    secret = 5
    oracle = FaultOracle(secret, 3, fault=deterministic_fault_fixed)
    result = recover(
        oracle,
        WEIERSTRASS.scale(BASE_POINT, secret),
        max_candidate_x=5000,
        fault_model=deterministic_fault_fixed,
        offline_fallback=False,
    )
    expected.extend(
        map(str, (result.recovered, result.oracle_queries, result.candidate_points))
    )
    assert actual == expected


def test_fixed_framing_recovers_small_scalar_without_fallback() -> None:
    secret = 5
    public = WEIERSTRASS.scale(BASE_POINT, secret)
    oracle = FaultOracle(secret, secret.bit_length(), fault=deterministic_fault_fixed)
    result = recover(
        oracle,
        public,
        max_candidate_x=5000,
        fault_model=deterministic_fault_fixed,
        offline_fallback=False,
    )
    assert result.recovered == secret
    assert not result.used_offline_fallback
