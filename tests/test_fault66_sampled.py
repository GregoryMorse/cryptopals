"""Exercise the bounded scalar route on a small, controlled source."""

from pathlib import Path
import subprocess

import pytest

from Python.Set8.elliptic_curve import BASE_ORDER, BASE_POINT, WEIERSTRASS
from Python.Set8.Solution8_66 import (
    FULL_WIDTH_BITS,
    FaultOracle,
    recover_with_scalar_candidates,
    sample_nonzero_scalar,
)


def small_route_vector(*, manual: bool = False) -> list[str]:
    point = BASE_POINT
    three = WEIERSTRASS.scale(point, 3)

    def controlled_fault(left, right) -> bool:
        return left == right and left == three

    public = WEIERSTRASS.scale(point, 5)
    early_draws = 0

    def early_draw(bits: int) -> int:
        nonlocal early_draws
        early_draws += 1
        return 0

    result = recover_with_scalar_candidates(
        FaultOracle(5, 3, fault=controlled_fault, manual_arithmetic=manual),
        public,
        raw_draw=early_draw,
        trials_per_stage=3,
        manual=manual,
    )
    exhausted_draws = 0

    def exhausted_draw(bits: int) -> int:
        nonlocal exhausted_draws
        exhausted_draws += 1
        return 0

    with pytest.raises(RuntimeError, match="stage exhausted"):
        recover_with_scalar_candidates(
            FaultOracle(5, 3, fault=lambda left, right: False,
                        manual_arithmetic=manual),
            public,
            raw_draw=exhausted_draw,
            trials_per_stage=2,
            manual=manual,
        )
    with pytest.raises(RuntimeError, match="sampler exhausted"):
        sample_nonzero_scalar(lambda bits: (1 << FULL_WIDTH_BITS) - 1)
    assert result.recovered == 5
    assert result.oracle_queries == 1
    assert result.candidate_points == 1
    assert result.used_offline_fallback is False
    assert early_draws == 1
    assert exhausted_draws == 2

    # An unclassified candidate is counted without calling the victim.
    skipped_words = iter((1, 0))
    skipped = recover_with_scalar_candidates(
        FaultOracle(5, 3, fault=controlled_fault, manual_arithmetic=manual),
        public,
        raw_draw=lambda bits: next(skipped_words),
        trials_per_stage=2,
        manual=manual,
    )
    assert (skipped.recovered, skipped.oracle_queries, skipped.candidate_points) == (
        5, 1, 2
    )

    # A classified candidate can cost a query and still fail before success.
    six = WEIERSTRASS.scale(point, 6)

    def fault_at_six(left, right) -> bool:
        return left == right and left == six

    faulted_words = iter((1, 2))
    faulted = recover_with_scalar_candidates(
        FaultOracle(6, 3, fault=fault_at_six, manual_arithmetic=manual),
        six,
        raw_draw=lambda bits: next(faulted_words),
        trials_per_stage=2,
        manual=manual,
    )
    assert (faulted.recovered, faulted.oracle_queries, faulted.candidate_points) == (
        6, 2, 2
    )

    # Two reached stages share one sequential raw stream. The first sampler
    # rejects a word before accepting; the second starts at the next word.
    ten = WEIERSTRASS.scale(point, 10)
    public_nine = WEIERSTRASS.scale(point, 9)

    def two_stage_fault(left, right) -> bool:
        return left == right and left in (three, ten)

    two_stage_words = iter(((1 << FULL_WIDTH_BITS) - 1, 0, 1))
    two_stage_draws = 0

    def two_stage_draw(bits: int) -> int:
        nonlocal two_stage_draws
        assert bits == FULL_WIDTH_BITS
        two_stage_draws += 1
        return next(two_stage_words)

    two_stage = recover_with_scalar_candidates(
        FaultOracle(9, 4, fault=two_stage_fault, manual_arithmetic=manual),
        public_nine,
        raw_draw=two_stage_draw,
        trials_per_stage=3,
        manual=manual,
    )
    assert (two_stage.recovered, two_stage.oracle_queries,
            two_stage.candidate_points, two_stage_draws) == (9, 2, 2, 3)
    return [
        str(result.recovered),
        str(result.oracle_queries),
        str(result.candidate_points),
        str(result.used_offline_fallback),
        str(sample_nonzero_scalar(lambda bits: 0)),
        "True",
        str(early_draws),
        str(exhausted_draws),
        "True",
        str(skipped.recovered),
        str(skipped.oracle_queries),
        str(skipped.candidate_points),
        str(faulted.recovered),
        str(faulted.oracle_queries),
        str(faulted.candidate_points),
        str(two_stage.recovered),
        str(two_stage.oracle_queries),
        str(two_stage.candidate_points),
        str(two_stage_draws),
        str((1 << 125) - 1),
        str((1 << 120) | 0x7f),
    ]


def full_width_controlled_vector(*, manual: bool = False) -> list[str]:
    vector = []
    mixed = sum(1 << position for position in range(0, 121, 2))
    for interior in (0, mixed):
        wrong_branches = set()
        early_wrong_branches = set()
        prefix_point = BASE_POINT
        for stage in range(FULL_WIDTH_BITS - 2):
            doubled = WEIERSTRASS.add(prefix_point, prefix_point)
            added = WEIERSTRASS.add(doubled, BASE_POINT)
            bit = interior >> (122 - stage) & 1
            wrong = added if bit == 0 else doubled
            wrong_branches.add(wrong)
            if stage < 60:
                early_wrong_branches.add(wrong)
            prefix_point = doubled if bit == 0 else added

        def controlled_fault(left, right) -> bool:
            return left == right and left in wrong_branches

        for final_bit in (0, 1):
            secret = (1 << 124) | (interior << 1) | final_bit
            public = WEIERSTRASS.scale(BASE_POINT, secret)
            raw_draws = 0
            reject_first = interior != 0

            def raw_draw(bits: int) -> int:
                nonlocal raw_draws
                assert bits == FULL_WIDTH_BITS
                raw_draws += 1
                if reject_first and raw_draws & 1:
                    return BASE_ORDER - 1
                return 0

            result = recover_with_scalar_candidates(
                FaultOracle(secret, FULL_WIDTH_BITS, fault=controlled_fault,
                            manual_arithmetic=manual),
                public,
                raw_draw=raw_draw,
                trials_per_stage=1,
                manual=manual,
            )
            expected_raw_draws = 246 if reject_first else 123
            assert (result.recovered, result.oracle_queries,
                    result.candidate_points, raw_draws,
                    result.used_offline_fallback) == (
                        secret, 123, 123, expected_raw_draws, False
                    )
            vector.extend(map(str, (result.recovered, result.oracle_queries,
                                    result.candidate_points, raw_draws)))
        abort_secret = (1 << 124) | (interior << 1)
        abort_public = WEIERSTRASS.scale(BASE_POINT, abort_secret)
        abort_oracle = FaultOracle(abort_secret, FULL_WIDTH_BITS,
                                   fault=controlled_fault,
                                   manual_arithmetic=manual)
        abort_draws = 0

        def abort_raw_draw(bits: int) -> int:
            nonlocal abort_draws
            assert bits == FULL_WIDTH_BITS
            abort_draws += 1
            return 0 if abort_draws <= 60 else BASE_ORDER - 1

        with pytest.raises(RuntimeError, match="bounded nonzero-scalar sampler exhausted"):
            recover_with_scalar_candidates(
                abort_oracle, abort_public,
                raw_draw=abort_raw_draw,
                trials_per_stage=1,
                manual=manual,
            )
        assert (abort_oracle.queries, abort_draws) == (60, 60 + 256)
        vector.extend(map(str, (abort_oracle.queries, abort_draws)))

        def early_fault(left, right) -> bool:
            return left == right and left in early_wrong_branches

        exhausted_oracle = FaultOracle(abort_secret, FULL_WIDTH_BITS,
                                       fault=early_fault,
                                       manual_arithmetic=manual)
        exhausted_draws = 0

        def exhausted_raw_draw(bits: int) -> int:
            nonlocal exhausted_draws
            assert bits == FULL_WIDTH_BITS
            exhausted_draws += 1
            return 0

        with pytest.raises(RuntimeError, match="bounded scalar-candidate stage exhausted"):
            recover_with_scalar_candidates(
                exhausted_oracle, abort_public,
                raw_draw=exhausted_raw_draw,
                trials_per_stage=1,
                manual=manual,
            )
        assert (exhausted_oracle.queries, exhausted_draws) == (60, 61)
        vector.extend(map(str, (exhausted_oracle.queries, exhausted_draws)))

        wrong_public = WEIERSTRASS.scale(BASE_POINT, abort_secret + 2)
        final_oracle = FaultOracle(abort_secret, FULL_WIDTH_BITS,
                                   fault=controlled_fault,
                                   manual_arithmetic=manual)
        final_draws = 0

        def final_raw_draw(bits: int) -> int:
            nonlocal final_draws
            assert bits == FULL_WIDTH_BITS
            final_draws += 1
            return 0

        with pytest.raises(RuntimeError, match="public key did not resolve the final scalar bit"):
            recover_with_scalar_candidates(
                final_oracle, wrong_public,
                raw_draw=final_raw_draw,
                trials_per_stage=1,
                manual=manual,
            )
        assert (final_oracle.queries, final_draws) == (123, 123)
        vector.extend(map(str, (final_oracle.queries, final_draws)))
    return vector


def test_bounded_scalar_sampler_rejects_malformed_input() -> None:
    with pytest.raises(ValueError, match="125-bit"):
        sample_nonzero_scalar(lambda bits: 1 << bits)
    with pytest.raises(ValueError, match="positive draw cap"):
        sample_nonzero_scalar(lambda bits: 0, max_draws=0)


def test_bounded_scalar_route_matches_csharp() -> None:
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
        ["dotnet", str(binary), "--fault66-sampled-candidate"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    assert actual == small_route_vector()
    assert actual == small_route_vector(manual=True)


def test_full_width_controlled_route_matches_csharp() -> None:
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
        ["dotnet", str(binary), "--fault66-full-width-controlled"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    assert actual == full_width_controlled_vector()
    assert actual == full_width_controlled_vector(manual=True)
