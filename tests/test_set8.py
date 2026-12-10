"""Set 8 algebra, attack transcripts, official vectors, and full-scale GCM."""

import importlib
import json
import subprocess
import sys
from dataclasses import asdict
from fractions import Fraction
from functools import reduce
from itertools import product
from operator import xor
from pathlib import Path
from unittest.mock import patch

import pytest

from Python.Set8 import Solution8_57 as subgroup
from Python.Set8 import Solution8_58 as kangaroo
from Python.Set8 import Solution8_59 as invalid_curve
from Python.Set8 import Solution8_60 as twist
from Python.Set8 import Solution8_61 as duplicate
from Python.Set8 import Solution8_62 as biased
from Python.Set8 import Solution8_63 as repeated_gcm
from Python.Set8 import Solution8_64 as truncated_gcm
from Python.Set8 import Solution8_65 as extended_gcm
from Python.Set8 import Solution8_66 as faults
from Python.Set8 import number_theory
from Python.Set8 import p256_booth as booth
from Python.Set8 import p256_carry_fault as carry_fault
from Python.Set8.binary_matrix import (
    apply_rows,
    certify_homogeneous_basis,
    dot,
    dot_manual,
    independent_rows,
    solve_affine,
)
from Python.Set8.elliptic_curve import BASE_ORDER, BASE_POINT, MONTGOMERY, WEIERSTRASS
from Python.Set8.gcm import (
    GcmPacket,
    _blocks,
    authenticate,
    authentication_key,
    ctr_crypt,
    encrypt,
    ghash,
    length_block,
)
from Python.Set8.gf128 import (
    block_to_field,
    field_to_block,
    linear_roots,
    multiply,
    poly_multiply,
    power,
)
from Python.Set8.lattice import is_lll_reduced, lll_reduce
from Python.Set8.number_theory import (
    bounded_baby_step_giant_step,
    bounded_multiplicative_log,
    crt,
)
from Python.Set8.protocol import encode_integer, mac
from Python.Set8.rational import Rational
from Python.Set8.sea import count_points_sea


def test_certified_sea_python_csharp_report_parity(csharp_cli):
    expected = json.loads(json.dumps(asdict(count_points_sea(2, 3, 1009))))
    report = subprocess.run(
        [*csharp_cli, "--sea-count", "1009", "2", "3"],
        check=True,
        capture_output=True,
        text=True,
    )
    actual = json.loads(report.stdout.splitlines()[-1])
    assert actual.pop("certified") is True
    assert actual.pop("integer_relation") is False
    for name in ("field", "a", "b", "order", "trace", "modulus"):
        actual[name] = int(actual[name])
    assert actual == expected


def test_twist_transcript_manual_sha_hmac_matches_reference():
    for value in (0, 1, 255, 256, (1 << 128) - 1):
        assert encode_integer(value, manual=True) == encode_integer(value)
    for length in (0, 1, 63, 64, 65):
        secret = bytes(range(length))
        assert mac(secret, manual=True) == mac(secret)
    coordinate = twist.exact_twist_coordinate(11)
    for secret in (1, 5, 7, 11, 20):
        reference = twist.XOnlyVictim(secret)
        manual = twist.XOnlyVictim(secret, manual_mac=True)
        assert manual.exchange(coordinate) == reference.exchange(coordinate)
        expected = min(secret % 11, (-secret) % 11)
        assert twist.recover_unsigned_residue(manual, coordinate, 11) == expected
        assert twist.recover_unsigned_residue(reference, coordinate, 11) == expected


def test_twist_coordinate_search_rejects_impossible_orders():
    for order in (0, 1, twist.TWIST_ORDER + 1):
        with pytest.raises(ValueError, match="nontrivial divisor"):
            twist.exact_twist_coordinate(order)
    assert twist.exact_twist_coordinate(11, start=twist.FIELD + 2) == (
        twist.exact_twist_coordinate(11)
    )
    with pytest.raises(ValueError, match="complete prime factors"):
        twist.exact_twist_coordinate(twist.TWIST_ORDER // twist.ATTACK_MODULUS)
    assert twist.exact_twist_coordinate(twist.ATTACK_MODULUS, start=1000)


def test_twist_coordinate_search_exhausts_each_residue_once(monkeypatch):
    class NoTwistCoordinates:
        seen = []

        def is_curve_coordinate(self, u):
            self.seen.append(u)
            return True

    fake = NoTwistCoordinates()
    monkeypatch.setattr(twist, "FIELD", 7)
    monkeypatch.setattr(twist, "TWIST_ORDER", 14)
    monkeypatch.setattr(twist, "MONTGOMERY", fake)
    with pytest.raises(ArithmeticError, match="no exact-order twist coordinate"):
        twist.exact_twist_coordinate.__wrapped__(7, start=2)
    assert fake.seen == [2, 3, 4, 5, 6, 1]


@pytest.mark.parametrize("plain_length", (0, 1, 15, 16, 17, 31, 32, 33))
@pytest.mark.parametrize("aad_length", (0, 1, 16, 17))
@pytest.mark.parametrize("tag_bits", (32, 128))
def test_manual_aes_gcm_matches_platform_route(plain_length, aad_length, tag_bits):
    key = bytes(range(16))
    nonce = bytes(range(12))
    plaintext = bytes(index % 256 for index in range(plain_length))
    aad = bytes(index % 256 for index in range(aad_length))
    reference = encrypt(key, nonce, plaintext, aad, tag_bits=tag_bits)
    assert (
        encrypt(key, nonce, plaintext, aad, tag_bits=tag_bits, manual=True) == reference
    )
    assert ctr_crypt(key, nonce, plaintext, manual=True) == reference.ciphertext
    assert authenticate(key, reference, manual=True)
    assert authenticate(key, reference)
    bad_tag = bytes([reference.tag[0] ^ 1]) + reference.tag[1:]
    tampered = GcmPacket(nonce, reference.ciphertext, aad, bad_tag)
    assert not authenticate(key, tampered, manual=True)
    assert authentication_key(key, manual=True) == authentication_key(key)


def test_manual_aes_gcm_nist_vector_and_key_scope():
    packet = encrypt(bytes(16), bytes(12), bytes(16), manual=True)
    assert packet.ciphertext.hex() == "0388dace60b6a392f328c2b971b2fe78"
    assert packet.tag.hex() == "ab6e47d42cec13bdf53a67b21257bddf"
    with pytest.raises(ValueError, match="128-bit keys"):
        encrypt(bytes(24), bytes(12), b"", manual=True)
    for width in (24, 32):
        reference = encrypt(bytes(range(width)), bytes(12), bytes(16))
        assert authenticate(bytes(range(width)), reference)


def test_manual_pohlig_hellman_and_bsgs_match_reference():
    for exponent in (0, 1, 17, 21):
        target = pow(5, exponent, 23)
        assert (
            number_theory.baby_step_giant_step(5, target, 22, 23, manual=True)
            == exponent
        )
        assert (
            number_theory.pohlig_hellman_squarefree(5, target, 23, (2, 11), manual=True)
            == exponent
        )
        assert (
            number_theory.pohlig_hellman_squarefree(5, target, 23, (2, 11)) == exponent
        )


def test_lll62_row_receipt_replays_and_matches_csharp(csharp_cli):
    from scripts.certify_lll62 import RECEIPT, verify

    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    verify(receipt)
    report = json.loads(
        subprocess.run(
            [*csharp_cli, "--lll62-trace"], capture_output=True, text=True, check=True
        ).stdout
    )
    assert report["steps"] == receipt["steps"]
    assert report["reduced"] == receipt["reduced"]
    subprocess.run(
        [
            sys.executable,
            "scripts/generate_lll62_lean.py",
            "--chunk",
            "100",
            "--limit",
            "155",
        ],
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("number", range(57, 67))
def test_published_challenge(number):
    module = importlib.import_module(f"Python.Set8.Solution8_{number}")
    assert getattr(module, f"challenge{number}")()


def test_published_curve_order_certificates_match_csharp(csharp_cli):
    output = subprocess.run(
        [*csharp_cli, "--set", "8", "8.59"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for certificate in invalid_curve.published_order_certificates():
        assert (
            f"Certified curve order for b={certificate.b}: {certificate.order}; "
            f"witness order at least {certificate.guaranteed_point_order}"
        ) in output


@pytest.mark.parametrize("manual", [False, True])
def test_generalized_crt_accepts_shared_factors_and_rejects_conflicts(manual):
    assert crt((3, 5), (4, 6), manual=manual) == (11, 12)
    assert crt((3, 3), (4, 4), manual=manual) == (3, 4)
    assert crt((11, 2), (12, 3), manual=manual) == (11, 12)
    with pytest.raises(ValueError):
        crt((0, 1), (2, 4), manual=manual)
    with pytest.raises(ValueError):
        crt((3, 2), (4, 4), manual=manual)


@pytest.mark.parametrize("secret", [1, subgroup.Q - 1])
def test_subgroup_confinement_manual_and_reference_routes(secret):
    manual = subgroup.solve(secret, manual=True)
    reference = subgroup.solve(secret, manual=False)
    assert manual == reference
    assert manual.recovered == secret
    assert manual.modulus_product > subgroup.Q


def test_honest_dh_exchange_precedes_subgroup_attack():
    assert subgroup.honest_exchange(manual=True)
    assert subgroup.honest_exchange(manual=False)


def test_subgroup_transcript_matches_csharp(csharp_cli):
    result = subgroup.solve()
    output = subprocess.run(
        [*csharp_cli, "--set", "8", "8.57"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert f"Recovered DH secret: {result.recovered}" in output
    assert f"Subgroup orders: {', '.join(map(str, result.moduli))}" in output
    assert f"Recovered residues: {', '.join(map(str, result.residues))}" in output


def test_kangaroo_transcript_matches_csharp(csharp_cli):
    result = kangaroo.solve(manual=True)
    output = subprocess.run(
        [*csharp_cli, "--set", "8", "8.58"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert f"Official 2^20 index: {result.vector20}" in output
    assert f"Official 2^40 index: {result.vector40}" in output
    assert f"Confinement orders: {', '.join(map(str, result.moduli))}" in output
    assert f"Confinement residues: {', '.join(map(str, result.residues))}" in output
    assert (
        f"Confinement CRT residue: {result.residue} mod {result.residue_modulus}"
        in output
    )
    assert f"Bounded quotient: {result.quotient}" in output
    assert f"Recovered DH secret after confinement: {result.recovered}" in output


@pytest.mark.parametrize("secret", [-1, subgroup.Q])
def test_subgroup_confinement_rejects_out_of_range_secret(secret):
    with pytest.raises(ValueError):
        subgroup.solve(secret)


def test_official_kangaroo_vectors_and_invalid_curve_recovery():
    result = kangaroo.solve()
    assert (result.vector20, result.vector40) == (705485, 359579674340)
    assert subgroup.solve().recovered == subgroup.BOB_SECRET
    assert invalid_curve.solve().recovered == invalid_curve.ALICE_SECRET


def test_montgomery_global_sign_is_observationally_equivalent():
    result = twist.solve()
    assert result.recovered == result.actual_secret
    published_off_curve_u = 76600469441198017145391791613091732004
    assert not MONTGOMERY.is_curve_coordinate(published_off_curve_u)
    assert MONTGOMERY.ladder(published_off_curve_u, 11) == 0
    assert result.actual_secret in result.recovered_class
    assert result.recovered_class[0] + result.recovered_class[1] == BASE_ORDER
    assert {MONTGOMERY.ladder(4, scalar) for scalar in result.recovered_class} == {
        result.public_u
    }


def test_montgomery_ladder_matches_independent_affine_base_and_twist():
    boundary_scalars = (
        BASE_ORDER - 1,
        BASE_ORDER,
        BASE_ORDER + 1,
        2 * BASE_ORDER - 1,
        2 * BASE_ORDER,
        2 * BASE_ORDER + 1,
        (1 << 128) - 1,
    )
    for scalar in (*range(65), *boundary_scalars):
        point = WEIERSTRASS.scale(BASE_POINT, scalar)
        expected = 0 if point is None else (point[0] - 178) % MONTGOMERY.prime
        assert MONTGOMERY.ladder(4, scalar) == expected, scalar

    twist_u = next(
        value for value in range(2, 100) if not MONTGOMERY.is_curve_coordinate(value)
    )
    twist_point = twist._twist_point(twist_u)
    twist_scalars = (
        *range(33),
        twist.TWIST_ORDER - 1,
        twist.TWIST_ORDER,
        twist.TWIST_ORDER + 1,
        (1 << 128) - 1,
    )
    for scalar in twist_scalars:
        expected = twist._twist_u(twist.TWIST_CURVE.scale(twist_point, scalar))
        assert MONTGOMERY.ladder(twist_u, scalar) == expected

    with pytest.raises(ValueError, match="fixed ladder width"):
        MONTGOMERY.ladder(4, 1 << MONTGOMERY.prime.bit_length())


def test_twist_host_probes_match_kernel_checked_coordinates():
    expected = {
        11: 173527332646559565669040569905840307859,
        107: 215154098129284057249603159073175023533,
        197: 52396524416597651409496864644031797999,
        1621: 130899696053598384967121774002506011072,
        105143: 40849869740882110723072970343589825,
        405373: 180463862953742215773752531127002241311,
        2323367: 221386548360177329638911329950626002622,
    }
    assert twist.TWIST_FACTORS == tuple(expected)
    assert all(MONTGOMERY.is_curve_coordinate(u) for u in range(2, 6))
    assert not MONTGOMERY.is_curve_coordinate(6)
    for order, coordinate in expected.items():
        assert twist.exact_twist_coordinate(order) == coordinate
        assert MONTGOMERY.ladder(coordinate, order) == 0
        assert MONTGOMERY.ladder(coordinate, 1) == coordinate

    combined = 215088489666258238760691880172832029182
    assert not MONTGOMERY.is_curve_coordinate(1000)
    assert twist.exact_twist_coordinate(twist.ATTACK_MODULUS, start=1000) == combined
    assert MONTGOMERY.ladder(combined, twist.ATTACK_MODULUS) == 0
    assert all(
        MONTGOMERY.ladder(combined, twist.ATTACK_MODULUS // order) != 0
        for order in expected
    )


def test_twist_signed_crt_enumeration_covers_secret_class():
    modulus = twist.ATTACK_MODULUS
    for secret in (
        0,
        1,
        modulus - 1,
        modulus,
        modulus + 1,
        twist.ALICE_SECRET,
        BASE_ORDER - 1,
        BASE_ORDER + 1,
    ):
        unsigned = tuple(
            min(secret % factor, (-secret) % factor) for factor in twist.TWIST_FACTORS
        )
        assert secret % modulus in twist.signed_crt_candidates(unsigned)


def test_twist_zero_residue_has_one_global_sign_class():
    modulus = twist.ATTACK_MODULUS
    candidates = twist.signed_crt_candidates((0,) * len(twist.TWIST_FACTORS))
    assert candidates == (0,)
    assert twist.narrow_global_sign(twist.XOnlyVictim(modulus), candidates) == (0,)


def test_twist_recovers_valid_multiple_of_attack_modulus():
    result = twist.solve(twist.ATTACK_MODULUS)
    assert result.partial_candidates == (0,)
    assert result.recovered == twist.ATTACK_MODULUS


def test_twist_batched_jacobian_walk_matches_independent_affine_group():
    probes = (
        (twist.exact_twist_coordinate(11), 3 * 11 + 5),
        (twist.exact_twist_coordinate(107), 2 * 107 + 5),
        (twist.exact_twist_coordinate(197), 197 + 5),
        (twist.exact_twist_coordinate(twist.ATTACK_MODULUS, start=1000), 64),
    )
    for u, steps in probes:
        generator = twist._twist_point(u)
        assert generator is not None
        projective = twist._Jacobian()
        affine = None
        for start in range(0, steps, 17):
            window = []
            expected = []
            expected_points = []
            for _ in range(min(17, steps - start)):
                window.append(projective)
                expected.append(twist._twist_u(affine))
                expected_points.append(affine)
                projective = twist._jacobian_add_fixed(projective, generator)
                affine = twist.TWIST_CURVE.add(affine, generator, validate=False)
            assert twist._batch_twist_u(window) == expected
            assert twist._batch_affine(window) == expected_points
            doubled = twist._jacobian_double(projective)
            affine_double = twist.TWIST_CURVE.add(affine, affine, validate=False)
            assert twist._batch_twist_u([doubled]) == [twist._twist_u(affine_double)]


def test_twist_batched_bsgs_covers_interval_and_short_order():
    base = WEIERSTRASS.scale(BASE_POINT, 7)
    target = WEIERSTRASS.scale(BASE_POINT, 35)
    assert twist._ec_baby_step_giant_step(base, target, 13) == 5
    order_two = WEIERSTRASS.point_from_x(178)
    assert order_two is not None
    assert twist._ec_baby_step_giant_step(order_two, order_two, 20) == 1
    assert base is not None
    wide_exponent = 3 * 5001 + 17
    wide_target = WEIERSTRASS.scale(base, wide_exponent)
    assert (
        twist._ec_baby_step_giant_step(base, wide_target, 25_000_000) == wide_exponent
    )
    with pytest.raises(ValueError, match="outside"):
        twist._ec_baby_step_giant_step(base, target, 4)


def test_twist_completion_handles_identity_target():
    secret = 5
    public_u = MONTGOMERY.ladder(4, secret)
    assert (
        twist.complete_with_kangaroo(public_u, (secret, twist.ATTACK_MODULUS - secret))
        == secret
    )


def test_bounded_baby_step_giant_step_covers_interval_and_rejects_nonmembers():
    def combine(left, right):
        return (left + right) % 101

    def scale(point, scalar):
        return point * scalar % 101

    def negate(point):
        return -point % 101

    for secret in range(100):
        assert (
            bounded_baby_step_giant_step(
                combine, scale, negate, 0, 7, scale(7, secret), secret
            )
            == secret
        )

    with pytest.raises(ValueError, match="outside the generated subgroup"):
        bounded_baby_step_giant_step(
            lambda left, right: (left + right) % 12,
            lambda point, scalar: point * scalar % 12,
            lambda point: -point % 12,
            0,
            4,
            2,
            20,
        )


def test_multiplicative_kangaroo_uses_complete_bounded_fallback(monkeypatch):
    target = pow(2, 37, 101)
    assert bounded_multiplicative_log(2, target, 101, 40) == 37
    assert bounded_multiplicative_log(4, 4, 15, 20) == 1
    assert (
        bounded_multiplicative_log(
            2, target, 101, 40, power=number_theory.pow_mod_manual
        )
        == 37
    )
    assert (
        bounded_multiplicative_log(4, 4, 15, 20, power=number_theory.pow_mod_manual)
        == 1
    )
    assert (
        number_theory.multiplicative_kangaroo(
            2, pow(2, 10, 101), 101, 5, 40, jump_bits=4, runway=1
        )
        == 10
    )

    def escaped(*_args, **_kwargs):
        raise RuntimeError("bounded kangaroo escaped")

    monkeypatch.setattr(number_theory, "pollard_kangaroo", escaped)
    assert (
        number_theory.multiplicative_kangaroo(2, target, 101, 5, 40, jump_bits=3) == 37
    )
    assert (
        number_theory.multiplicative_kangaroo(
            2,
            target,
            101,
            5,
            40,
            jump_bits=3,
            power=number_theory.pow_mod_manual,
        )
        == 37
    )


def test_kangaroo_wild_walk_has_explicit_step_cap():
    with pytest.raises(RuntimeError, match="walk cap"):
        number_theory.pollard_kangaroo(
            lambda left, right: left * right % 101,
            lambda point, scalar: number_theory.pow_mod_manual(point, scalar, 101),
            1,
            2,
            number_theory.pow_mod_manual(2, 37, 101),
            0,
            40,
            jump_bits=2,
            runway=1,
            wild_step_factor=1,
            partition=lambda _: 0,
        )


def test_twist_completion_falls_back_to_deterministic_log(monkeypatch):
    secret = 37  # Its lifted y-coordinate matches the canonical square root.
    monkeypatch.setattr(twist, "ATTACK_MODULUS", 7)
    monkeypatch.setattr(twist, "BASE_ORDER", 100)

    def escaped(*_args, **_kwargs):
        raise RuntimeError("bounded kangaroo escaped")

    monkeypatch.setattr(twist, "_ec_kangaroo", escaped)
    assert (
        twist.complete_with_kangaroo(MONTGOMERY.ladder(4, secret), (secret % 7,))
        == secret
    )


def test_duplicate_signature_domains_and_exact_lll_postcondition():
    selected = duplicate.solve()
    hashed = duplicate.message_hash()
    assert duplicate.ecdsa_verify(
        hashed, selected.signature, selected.original_public, BASE_POINT
    )
    assert duplicate.ecdsa_verify(
        hashed, selected.signature, selected.forged_public, selected.forged_base
    )
    lattice = biased.solve()
    assert lattice.recovered == biased.PRIVATE_KEY
    assert (
        *(-item.nonce for item in lattice.signatures),
        -biased.PRIVATE_KEY,
        biased.BASE_ORDER,
    ) in lattice.reduced_basis
    assert is_lll_reduced([list(row) for row in lattice.reduced_basis])
    assert WEIERSTRASS.scale(BASE_POINT, lattice.recovered) is not None


def test_duplicate_rsa_factor_table_rejects_a_complete_composite_table():
    factors = duplicate.EVE_P_FACTORS
    merged = (factors[0] * factors[1], *factors[2:])
    assert duplicate._valid_rsa_factor_table(duplicate.EVE_P, factors)
    assert duplicate._valid_rsa_factor_table(duplicate.EVE_Q, duplicate.EVE_Q_FACTORS)
    assert duplicate.prod(merged) == duplicate.EVE_P - 1
    assert not duplicate._valid_rsa_factor_table(duplicate.EVE_P, merged)


def test_biased_ecdsa_manual_rational_replays_the_exact_lll_trace():
    signatures = tuple(biased.sign(index) for index in range(biased.SIGNATURE_COUNT))
    basis = biased.hidden_number_basis(signatures)
    reference_steps = []
    manual_steps = []
    reference = lll_reduce(basis, trace=reference_steps.append)
    manual = lll_reduce(basis, trace=manual_steps.append, manual=True)
    assert len(reference_steps) == 15_417
    assert manual_steps == reference_steps
    assert manual == reference
    assert is_lll_reduced(manual, manual=True)


def test_manual_rational_arithmetic_agrees_with_reference():
    for (left_n, left_d), (right_n, right_d) in product(
        product(range(-3, 4), range(1, 5)), repeat=2
    ):
        left, right = Rational(left_n, left_d), Rational(right_n, right_d)
        expected_left = Fraction(left_n, left_d)
        expected_right = Fraction(right_n, right_d)
        for actual, expected in (
            (left + right, expected_left + expected_right),
            (left - right, expected_left - expected_right),
            (left * right, expected_left * expected_right),
        ):
            assert (actual.numerator, actual.denominator) == (
                expected.numerator,
                expected.denominator,
            )
        assert (left < right) == (expected_left < expected_right)
        assert (left == right) == (expected_left == expected_right)
        if right_n:
            actual = left / right
            expected = expected_left / expected_right
            assert (actual.numerator, actual.denominator) == (
                expected.numerator,
                expected.denominator,
            )


def test_duplicate_ecdsa_rejects_points_outside_claimed_subgroup():
    selected = duplicate.solve()
    hashed = duplicate.message_hash()
    order_two = WEIERSTRASS.point_from_x(178)
    assert order_two is not None
    assert WEIERSTRASS.scale(order_two, 2) is None
    assert WEIERSTRASS.scale(order_two, BASE_ORDER) is not None
    assert not duplicate.ecdsa_verify(hashed, selected.signature, order_two, BASE_POINT)
    assert not duplicate.ecdsa_verify(
        hashed, selected.signature, selected.original_public, order_two
    )
    for chosen_secret in (0, BASE_ORDER):
        with pytest.raises(ValueError, match="outside the subgroup"):
            duplicate.duplicate_ecdsa_key(
                hashed, selected.signature, selected.original_public, chosen_secret
            )
    with pytest.raises(ValueError, match="public domain is invalid"):
        duplicate.duplicate_ecdsa_key(
            hashed, selected.signature, order_two, duplicate.EVE_SECRET
        )


def test_manual_gcm_matches_nist_zero_vector_and_nonce_reuse_forgery():
    packet = encrypt(bytes(16), bytes(12), bytes(16))
    assert packet.ciphertext.hex() == "0388dace60b6a392f328c2b971b2fe78"
    assert packet.tag.hex() == "ab6e47d42cec13bdf53a67b21257bddf"
    result = repeated_gcm.solve()
    assert result.recovered_key == result.actual_key
    assert result.source.ciphertext != result.forged.ciphertext
    assert authenticate(repeated_gcm.KEY, result.source)
    assert authenticate(repeated_gcm.KEY, result.forged)
    # Independent field distributivity check in the representation GCM uses.
    a, b, c = 0x1234, 0x5678, 0x9ABC
    assert multiply(a, b ^ c) == multiply(a, b) ^ multiply(a, c)


def test_nonce_reuse_rejects_ambiguous_roots():
    packet = GcmPacket(bytes(12), b"", b"", bytes(16))
    with pytest.raises(RuntimeError, match="expected one transcript-consistent root"):
        repeated_gcm.identify_key((0, 1), (packet,))
    assert repeated_gcm.identify_key((0, 1), (packet,), certified_key=0) == 0
    with pytest.raises(RuntimeError, match="not transcript-consistent"):
        repeated_gcm.identify_key((0, 1), (packet,), certified_key=2)


def test_nonce_reuse_attack_uses_only_packet_oracle():
    class PacketOracle:
        def capture(self, plaintext: bytes, aad: bytes) -> GcmPacket:
            return encrypt(repeated_gcm.KEY, repeated_gcm.NONCE, plaintext, aad)

    attempt = repeated_gcm.attack(PacketOracle())
    assert attempt.recovered_key == authentication_key(repeated_gcm.KEY)
    assert authenticate(repeated_gcm.KEY, attempt.forged)


def test_one_block_recovery_rejects_zero_difference():
    packet = encrypt(repeated_gcm.KEY, repeated_gcm.NONCE, bytes(16), b"lesson=63")
    with pytest.raises(ValueError, match="ciphertext blocks must differ"):
        repeated_gcm.recover_one_block_key(packet, packet)


def test_zero_polynomial_does_not_masquerade_as_no_roots():
    with pytest.raises(ValueError, match="every field element"):
        linear_roots(())
    assert linear_roots((1,)) == ()


def test_trace_basis_splits_distinct_and_repeated_linear_roots():
    roots = (0, 1, 2, 0x1234, 0xABCDEF0123456789)
    polynomial = (1,)
    for root in roots:
        polynomial = poly_multiply(polynomial, (root, 1))
    assert linear_roots(polynomial) == tuple(sorted(roots))
    assert linear_roots(poly_multiply(polynomial, (roots[2], 1))) == tuple(
        sorted(roots)
    )


def test_gf128_polynomial_bit_vectors():
    first_bit = bytes.fromhex("80" + "00" * 15)
    assert block_to_field(first_bit) == 1
    assert field_to_block(1) == first_bit
    assert multiply(1 << 127, 2) == 0x87
    assert (
        multiply(
            0x123456789ABCDEF0123456789ABCDEF0,
            0xFEDCBA9876543210FEDCBA9876543210,
        )
        == 0x25CFEE53719BB81D3FD5F4496B81A195
    )
    assert multiply(2, power(2, -1)) == 1


def test_gf128_byte_reversal_for_every_byte():
    for value in range(256):
        block = bytes([value]) + bytes(15)
        reversed_bits = sum(((value >> bit) & 1) << (7 - bit) for bit in range(8))
        assert block_to_field(block) == reversed_bits
        assert field_to_block(reversed_bits) == block
    for block in (bytes(range(16)), bytes(reversed(range(16))), bytes([0xA5] * 16)):
        expected = int(f"{int.from_bytes(block, 'big'):0128b}"[::-1], 2)
        assert block_to_field(block) == expected


def test_gf128_rabin_certificate_vectors():
    half = 2
    for _ in range(64):
        half = multiply(half, half)
    assert half == 0x61651FEA6B5832B944E598A795A299F6
    assert multiply(half ^ 2, 0x9E4AF928DDBC838A41A8CAFD2C95B018) == 1
    full = half
    for _ in range(64):
        full = multiply(full, full)
    assert full == 2


def test_truncated_gcm_rank_certified_window_skips_dependent_effects(monkeypatch):
    maps = []
    for effect in (1, 1, 2):
        rows = [0] * 128
        rows[31] = effect
        maps.append(tuple(rows))
    window = truncated_gcm._progress_window(
        (1, 2, 4), maps=tuple(maps), candidates=(1, 2), forced=31
    )
    assert window == (1, 4)
    assert truncated_gcm._explicit_span_window((1, 2, 4), (1, 1, 2), 2) == window
    independent = tuple(1 << bit for bit in range(17))
    assert (
        truncated_gcm._explicit_span_window(independent, independent, 17) == independent
    )
    truncated_gcm._certify_progress_window(window, [], tuple(maps), (1, 2), 31)
    with pytest.raises(ArithmeticError, match="independent public effects"):
        truncated_gcm._certify_progress_window((1, 2), [], tuple(maps), (1, 2), 31)
    original_map = truncated_gcm._map_for_tweak
    with monkeypatch.context() as patcher:
        patcher.setattr(
            truncated_gcm,
            "_map_for_tweak",
            lambda source, tweak: tuple(
                value ^ (1 if index == 31 else 0)
                for index, value in enumerate(original_map(source, tweak))
            ),
        )
        with pytest.raises(ArithmeticError, match="disagrees with source rows"):
            truncated_gcm._certify_progress_window(window, [], tuple(maps), (1, 2), 31)
    assert all(
        truncated_gcm._improves_rank(
            tweak, maps=tuple(maps), knowledge=(), forced=31, old_rank=0
        )
        for tweak in (1, 4, 5)
    )
    assert truncated_gcm._accepted_tweak(
        window, lambda tweak: tweak.bit_count() % 2 == 0, 1
    ) == (5, 2)


def test_truncated_gcm_source_row_fallback_finds_seventeen(monkeypatch):
    independent = tuple(1 << index for index in range(17))
    maps = []
    for index in range(17):
        rows = [0] * 128
        rows[16 + index // 2] = 1 << (index % 2)
        maps.append(tuple(rows))
    monkeypatch.setattr(truncated_gcm, "_xor_selected", lambda _effects, _tweak: 0)
    assert (
        truncated_gcm._progress_window(
            independent, maps=tuple(maps), candidates=(1, 2), forced=16
        )
        == independent
    )


def test_truncated_gcm_retries_with_sixteen_forced_bits():
    maps = []
    for index in range(17):
        rows = [0] * 128
        rows[16 + index // 2] = 1 << (index % 2)
        maps.append(tuple(rows))
    maps.extend([tuple([0] * 128)] * (truncated_gcm.VARIABLES - len(maps)))
    forced, window = truncated_gcm._select_progress_window(
        tuple(maps), (1, 2), preferred_forced=31
    )
    assert forced == 16
    assert len(window) == 17
    assert len(set(window)) == len(window)


def test_truncated_gcm_csharp_fallback_window(csharp_cli):
    report = subprocess.run(
        [*csharp_cli, "--gcm64-fallback-check"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "sixteen-bit progress fallback passed" in report.stdout


def test_truncated_gcm_csharp_boundary_windows(csharp_cli):
    report = subprocess.run(
        [*csharp_cli, "--gcm64-boundaries-check"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "boundary windows passed" in report.stdout


def test_truncated_gcm_dependency_rows_match_source_columns_and_manual_dot():
    maps = truncated_gcm.variable_maps()
    for power_index in (1, 9, 17):
        for delta_bit in (0, 37, 127):
            for input_bit in (0, 61, 127):
                value = 1 << input_bit
                for _ in range(power_index):
                    value = multiply(value, value)
                column = multiply(1 << delta_bit, value)
                for output in (0, 16, 31):
                    row = maps[(power_index - 1) * 128 + delta_bit][output]
                    assert (row >> input_bit) & 1 == (column >> output) & 1
    candidates = (0, 1, (1 << 127) | (1 << 61) | 1)
    equations = truncated_gcm._dependency_system(
        maps, candidates, truncated_gcm.TAG_BITS
    )
    for output in (0, 16, 31):
        for candidate_index, candidate in enumerate(candidates):
            equation = equations[output * len(candidates) + candidate_index]
            for variable in (0, 127, 128, truncated_gcm.VARIABLES - 1):
                assert (equation >> variable) & 1 == dot_manual(
                    maps[variable][output], candidate, 128
                )


@pytest.mark.parametrize(
    "candidate",
    (0x61651FEA6B5832B944E598A795A299F6, (1 << 127) | (1 << 91) | (1 << 37) | 1),
)
def test_truncated_gcm_full_packed_dependency_against_field_effect(candidate):
    """Check every editable variable and visible row via field multiplication."""
    maps = truncated_gcm.variable_maps()
    expected_effects = []
    frobenius = candidate
    for _power in truncated_gcm.POWER_INDICES:
        frobenius = multiply(frobenius, frobenius)
        for delta_bit in range(128):
            variable = len(expected_effects)
            expected = multiply(1 << delta_bit, frobenius)
            assert apply_rows(maps[variable], candidate) == expected
            expected_effects.append(expected)
    assert len(expected_effects) == truncated_gcm.VARIABLES
    equations = truncated_gcm._dependency_system(
        maps, (candidate,), truncated_gcm.TAG_BITS
    )
    for output in range(truncated_gcm.TAG_BITS):
        expected_row = sum(
            ((effect >> output) & 1) << variable
            for variable, effect in enumerate(expected_effects)
        )
        assert equations[output] == expected_row


@pytest.mark.parametrize("dimension", (2, 17, 18, 64, 127, 128))
def test_truncated_gcm_fallback_window_candidate_dimensions(dimension):
    maps = truncated_gcm.variable_maps()
    candidates = tuple(1 << bit for bit in range(dimension))
    forced, window = truncated_gcm._select_progress_window(maps, candidates, 16)
    assert forced == 16
    assert len(window) == 17
    signatures = []
    for tweak in window:
        difference = truncated_gcm._map_for_tweak(maps, tweak)
        assert all(
            dot(difference[row], candidate) == 0
            for row in range(forced)
            for candidate in candidates
        )
        signature = 0
        for row in range(forced, truncated_gcm.TAG_BITS):
            for candidate_index, candidate in enumerate(candidates):
                signature |= dot(difference[row], candidate) << (
                    (row - forced) * dimension + candidate_index
                )
        signatures.append(signature)
    assert (
        len(independent_rows(signatures, (truncated_gcm.TAG_BITS - forced) * dimension))
        == 17
    )


def test_truncated_gcm_guaranteed_tweak_search():
    tweak, queries = truncated_gcm._accepted_tweak(
        (1, 2, 4), lambda candidate: candidate & 3 == 0, 2
    )
    assert (tweak, queries) == (4, 7)


def test_truncated_gcm_rank_127_probe_distinguishes_zero_key():
    rows = [0] * 128
    rows[0] = 1
    maps = (tuple(rows),)
    queried: list[int] = []

    def accepts_zero(tweak: int) -> bool:
        queried.append(tweak)
        return True

    assert truncated_gcm._disambiguate_zero_key(accepts_zero, maps, 1) == (0, 1)
    assert queried == [1]
    assert truncated_gcm._disambiguate_zero_key(lambda _: False, maps, 1) == (1, 1)
    with pytest.raises(ValueError, match="nonzero"):
        truncated_gcm._disambiguate_zero_key(accepts_zero, maps, 0)


def test_truncated_gcm_real_probe_stays_within_proved_128_columns():
    maps = truncated_gcm.variable_maps()
    queried: list[int] = []

    def reject(tweak: int) -> bool:
        queried.append(tweak)
        return False

    for candidate in (1, 1 << 127, authentication_key(truncated_gcm.KEY)):
        queried.clear()
        assert truncated_gcm._disambiguate_zero_key(reject, maps, candidate) == (
            candidate,
            1,
        )
        assert len(queried) == 1 and 0 < queried[0] < 1 << 128


def test_truncated_gcm_incremental_gray_windows_cover_every_choice():
    seen: list[int] = []
    for width in range(1, 10):

        def reject(candidate: int) -> bool:
            seen.append(candidate)
            return False

        for basis_size in (width, width + 1, 2 * width + 1):
            seen.clear()
            basis = tuple(1 << bit for bit in range(basis_size))
            with pytest.raises(ArithmeticError, match="did not advance"):
                truncated_gcm._accepted_tweak(basis, reject, width - 1)
            first_window = seen[: (1 << width) - 1]
            step = max(1, basis_size // width)
            selected = tuple((bit * step) % basis_size for bit in range(width))
            expected = {
                sum(basis[selected[bit]] for bit in range(width) if mask >> bit & 1)
                for mask in range(1, 1 << width)
            }
            assert len(first_window) == len(expected)
            assert set(first_window) == expected
            if basis_size == width:
                assert len(seen) == (1 << width) - 1


def test_truncated_gcm_full_seventeen_bit_gray_scan():
    basis = tuple(1 << (128 * index + (7 * index) % 128) for index in range(17))
    queries = 0

    def reject(tweak: int) -> bool:
        nonlocal queries
        queries += 1
        gray = queries ^ (queries >> 1)
        expected = reduce(
            xor,
            (value for index, value in enumerate(basis) if gray >> index & 1),
            0,
        )
        assert tweak == expected
        fast_bit = (queries & -queries).bit_length() - 1
        assert fast_bit == truncated_gcm._trailing_zero_index_manual(queries)
        return False

    with pytest.raises(ArithmeticError, match="did not advance"):
        truncated_gcm._accepted_tweak(basis, reject, 16)
    assert queries == (1 << 17) - 1
    with pytest.raises(ValueError, match="positive"):
        truncated_gcm._trailing_zero_index_manual(0)


def test_bit_packed_affine_solver():
    # x0+x1=1, x1+x2=0: particular plus one-dimensional nullspace.
    solution = solve_affine([0b011, 0b110], [1, 0], 3)
    assert solution.rank == 2 and len(solution.nullspace) == 1
    assert apply_rows((0b011, 0b110), solution.particular) == 0b01
    assert apply_rows((0b011, 0b110), solution.nullspace[0]) == 0


def test_bit_packed_affine_solver_exhaustive_small_systems():
    """Compare both affine and homogeneous branches with all small assignments."""
    for columns in range(5):
        for row0, row1 in product(range(1 << columns), repeat=2):
            rows = (row0, row1)
            for right0, right1 in product((0, 1), repeat=2):
                values = (right0, right1)
                expected = {
                    vector
                    for vector in range(1 << columns)
                    if tuple(dot_manual(row, vector, columns) for row in rows) == values
                }
                if not expected:
                    with pytest.raises(ValueError, match="inconsistent"):
                        solve_affine(list(rows), list(values), columns)
                    continue
                solution = solve_affine(
                    list(rows), list(values), columns, certify_rows=True
                )
                certify_homogeneous_basis(
                    list(rows),
                    solution.nullspace,
                    columns,
                    solution.rank,
                    solution.free_columns,
                    solution.pivot_columns,
                    solution.pivot_rows,
                    solution.row_provenance,
                )
                assert solution.rank + len(solution.nullspace) == columns
                actual = {
                    reduce(
                        xor,
                        (
                            basis
                            for index, basis in enumerate(solution.nullspace)
                            if selection >> index & 1
                        ),
                        solution.particular,
                    )
                    for selection in range(1 << len(solution.nullspace))
                }
                assert actual == expected


def test_binary_basis_certificate_rejects_invalid_results():
    with pytest.raises(ArithmeticError, match="violates an equation"):
        certify_homogeneous_basis([1], (1,), 2, 1, (0,), (0,), (1,), (1,))
    with pytest.raises(ArithmeticError, match="wrong rank or nullity"):
        certify_homogeneous_basis([1], (2,), 2, 0, (1,), (), (), ())
    with pytest.raises(ArithmeticError, match="onehot free-column minor"):
        certify_homogeneous_basis([1], (2,), 2, 1, (0,), (0,), (1,), (1,))
    with pytest.raises(ArithmeticError, match="pivot provenance or minor"):
        certify_homogeneous_basis([1], (2,), 2, 1, (1,), (0,), (1,), (0,))


@pytest.mark.parametrize("count", (1, 2, 17))
def test_gcm_half_block_length_extension_matches_ghash(count):
    original = bytes((index * 37 + 11) & 0xFF for index in range(16 * count - 8))
    extended = original + bytes(8)
    assert _blocks(original) == _blocks(extended)
    old_length = length_block(0, len(original))
    new_length = length_block(0, len(extended))
    delta = block_to_field(old_length) ^ block_to_field(new_length)
    for h in (0, 1, 0x61651FEA6B5832B944E598A795A299F6):
        assert ghash(h, b"", original) ^ ghash(h, b"", extended) == multiply(delta, h)


def test_gcm_length_block_rejects_out_of_range_lengths():
    assert length_block(0, 16) == bytes(15) + bytes([128])
    old = length_block(0, 16 * (1 << 17) - 8)
    new = length_block(0, 16 * (1 << 17))
    assert int.from_bytes(old, "big") == 0xFFFFC0
    assert int.from_bytes(new, "big") == 0x1000000
    assert block_to_field(old) ^ block_to_field(new) == block_to_field(
        (0x1FFFFC0).to_bytes(16, "big")
    )
    with pytest.raises(ValueError):
        length_block(-1, 0)
    with pytest.raises(ValueError):
        length_block(0, 1 << 61)


def test_gcm65_every_forced_packed_row_matches_word_columns():
    maps = truncated_gcm.variable_maps()
    assert len(maps) == 17 * 128
    powered = [1 << bit for bit in range(128)]
    for power_index in range(17):
        powered = [multiply(value, value) for value in powered]
        for delta_bit in range(128):
            reference_rows = [0] * 17
            for input_bit, value in enumerate(powered):
                product = multiply(1 << delta_bit, value)
                for output_bit in range(17):
                    reference_rows[output_bit] |= (
                        (product >> output_bit) & 1
                    ) << input_bit
            assert tuple(reference_rows) == maps[power_index * 128 + delta_bit][:17]
    receipt = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "docs/benchmarks/gcm65-forced-matrix.json"
        ).read_text(encoding="utf-8")
    )
    assert receipt["variables"] == len(maps)
    assert receipt["encoded_rows"] == len(maps) * receipt["forced_rows"]
    assert receipt["sha256"] == truncated_gcm.forced_matrix_sha256(
        receipt["forced_rows"]
    )


def test_gcm65_affine_rejection_receipt_matches_hosts_and_lean():
    from scripts.certify_gcm65 import RECEIPT, recompute, verify_lean_literals

    stored = json.loads(RECEIPT.read_text(encoding="utf-8"))
    assert recompute() == stored
    verify_lean_literals(stored)


def test_truncated_oracle_reuses_gray_deltas(monkeypatch):
    baseline = encrypt(
        truncated_gcm.KEY,
        truncated_gcm.NONCE,
        bytes(16 * truncated_gcm.MESSAGE_BLOCKS),
        aad=b"frame",
        tag_bits=truncated_gcm.TAG_BITS,
    )
    short_baseline = encrypt(
        truncated_gcm.KEY,
        truncated_gcm.NONCE,
        bytes(16),
        aad=b"frame",
        tag_bits=truncated_gcm.TAG_BITS,
    )
    with pytest.raises(ValueError, match="2\\^17 full blocks"):
        truncated_gcm.TruncatedTagOracle(truncated_gcm.KEY, short_baseline)
    oracle = truncated_gcm.TruncatedTagOracle(truncated_gcm.KEY, baseline)
    h = truncated_gcm.authentication_key(truncated_gcm.KEY)
    effects = tuple(
        apply_rows(mapping, h) for mapping in truncated_gcm.variable_maps()
    )
    stateless = truncated_gcm._xor_selected
    evaluations = 0

    def counted(values, selector):
        nonlocal evaluations
        evaluations += 1
        return stateless(values, selector)

    monkeypatch.setattr(truncated_gcm, "_xor_selected", counted)
    basis = tuple((1 << index) | (1 << (512 + 128 * index)) for index in range(5))
    tweak = 0
    for selection in range(1, 1 << len(basis)):
        bit = (selection & -selection).bit_length() - 1
        tweak ^= basis[bit]
        expected = stateless(effects, tweak) & ((1 << truncated_gcm.TAG_BITS) - 1) == 0
        assert oracle.accepts_tweak(tweak) == expected
    assert oracle.queries == 31
    assert evaluations == len(basis)

    with pytest.raises(ValueError):
        oracle.accepts_tweak(0)
    assert oracle.queries == 31
    arbitrary = (1 << 2175) | (1 << 128) | 17
    expected = stateless(effects, arbitrary) & ((1 << truncated_gcm.TAG_BITS) - 1) == 0
    assert oracle.accepts_tweak(arbitrary) == expected
    assert oracle.queries == 32
    candidate = truncated_gcm.GcmPacket(
        baseline.nonce,
        truncated_gcm._apply_tweak(baseline.ciphertext, arbitrary),
        baseline.aad,
        baseline.tag,
    )
    assert expected == oracle.authenticate(candidate)


def test_full_scale_truncated_gcm_and_affine_extension():
    recovered = truncated_gcm.solve()
    assert recovered.final_rank == 127
    assert recovered.recovered == recovered.actual
    assert len(recovered.forged_packet.ciphertext) == 16 * (1 << 17)
    assert recovered.source_packet.ciphertext != recovered.forged_packet.ciphertext
    assert authenticate(truncated_gcm.KEY, recovered.forged_packet)

    baseline = encrypt(
        truncated_gcm.KEY,
        truncated_gcm.NONCE,
        bytes(16 * truncated_gcm.MESSAGE_BLOCKS),
        tag_bits=truncated_gcm.TAG_BITS,
    )
    oracle = truncated_gcm.TruncatedTagOracle(truncated_gcm.KEY, baseline)
    for tweak in (1, 1 << 128, (1 << 255) | 1):
        candidate = truncated_gcm.GcmPacket(
            baseline.nonce,
            truncated_gcm._apply_tweak(baseline.ciphertext, tweak),
            baseline.aad,
            baseline.tag,
        )
        assert oracle.accepts_tweak(tweak) == oracle.authenticate(candidate)

    length_victim = extended_gcm.LengthExtensionVictim()
    improved = extended_gcm.solve(length_victim)
    assert improved.affine_attempt.forced_rows == 17
    assert improved.affine_attempt.tweak != 0
    assert not improved.affine_attempt.accepted and improved.used_fallback
    assert length_victim.queries == improved.fallback_queries + 2
    assert extended_gcm.audit_length_extension(
        improved.affine_attempt, truncated_gcm.KEY
    )
    assert authenticate(truncated_gcm.KEY, improved.accepted_packet)


def test_length_extension_fallback_uses_supplied_victim_key():
    alternative = bytes.fromhex("1056c84d9e37a2055fb3e148dc96702a")
    victim = extended_gcm.LengthExtensionVictim(alternative)
    result = extended_gcm.solve(victim)
    assert result.recovered == authentication_key(alternative)
    assert victim.queries == result.fallback_queries + 2
    assert authenticate(alternative, result.accepted_packet)


def test_full_rank_homogeneous_key_needs_no_probe():
    def unexpected_probe(_: int) -> bool:
        raise AssertionError("full rank determines the zero key")

    equations = [1 << bit for bit in range(128)]
    assert truncated_gcm._resolve_final_key(equations, (), unexpected_probe) == (0, 0)


def test_p256_booth_signed_windows():
    for window in range(64):
        digit = booth.signed_window(window)
        assert digit == booth.signed_window_source(window)
        assert -16 <= digit <= 16
    assert booth.signed_window(31) == 16
    assert booth.signed_window(32) == -16
    assert booth.signed_window(63) == 0
    for scalar in (
        0, 1, 15, 16, 17, 31, 32, 63,
        1 << 255, (1 << 256) - 1,
        *((1 << width) + offset for width in (64, 128, 192)
          for offset in (-1, 0, 1)),
        *((index * 0x9E3779B97F4A7C15) % (1 << 256) for index in range(64)),
    ):
        digits = booth.signed_windows(scalar)
        assert len(digits) == 52
        assert booth.go181_windows(scalar) == tuple(reversed(digits))
        assert booth.reconstruct(digits) == scalar
    with pytest.raises(ValueError):
        booth.signed_window(64)
    with pytest.raises(ValueError):
        booth.signed_windows(1 << 256)
    assert booth.P256_CURVE.contains(booth.P256_GENERATOR)
    assert booth.P256_CURVE.scale(booth.P256_GENERATOR, booth.P256_ORDER) is None
    for point in (
        booth.P256_GENERATOR,
        booth.P256_CURVE.scale(booth.P256_GENERATOR, 2),
    ):
        for scalar in (0, 1, 16, 31, booth.P256_ORDER - 1, booth.P256_ORDER):
            assert booth.multiply_signed(point, scalar) == booth.P256_CURVE.scale(
                point, scalar
            )
    # Wycheproof ECDH P-256 tcId 330–331, tagged CVE-2017-8932.
    wycheproof = (
        (
            "04023819813ac969847059028ea88a1f30dfbcde03fc791d3a252c6b41211882ea"
            "f93e4ae433cc12cf2a43fc0ef26400c0e125508224cdb649380f25479148a4ad",
            "2a265f8bcbdcaf94d58519141e578124cb40d64a501fba9c11847b28965bc737",
            "4d4de80f1534850d261075997e3049321a0864082d24a917863366c0724f5ae3",
        ),
        (
            "04cc11887b2d66cbae8f4d306627192522932146b42f01d3c6f92bd5c8ba739b06"
            "a2f08a029cd06b46183085bae9248b0ed15b70280c7ef13a457f5af382426031",
            "313f72ff9fe811bf573176231b286a3bdb6f1b14e05c40146590727a71c3bccd",
            "831c3f6b5f762d2f461901577af41354ac5f228c2591f84f8a6e51e2e3f17991",
        ),
    )
    for public_hex, private_hex, shared_x_hex in wycheproof:
        assert len(public_hex) == 130 and public_hex.startswith("04")
        point = (int(public_hex[2:66], 16), int(public_hex[66:], 16))
        scalar = int(private_hex, 16)
        assert booth.P256_CURVE.contains(point)
        signed = booth.multiply_signed(point, scalar)
        assert signed == booth.P256_CURVE.scale(point, scalar)
        assert signed is not None and signed[0] == int(shared_x_hex, 16)


def test_p256_carry_fault_noncanonical_interval():
    p, gap, limb = carry_fault.PRIME, carry_fault.CARRY_GAP, carry_fault.LIMB_MODULUS
    assert p + gap == limb
    assert gap * (1 << 32) < p < gap * (1 << 33)
    assert carry_fault.vulnerable_subtract(0, 0) == p
    assert carry_fault.vulnerable_subtract(gap - 1, 0) == limb - 1
    assert carry_fault.vulnerable_subtract(gap, 0) == gap
    assert carry_fault.assembly_limb_trace(0, 0).corrected_limbs == (
        0xFFFFFFFFFFFFFFFF,
        0x00000000FFFFFFFF,
        0,
        0xFFFFFFFF00000001,
    )
    values = (
        0, 1,
        *((1 << width) + offset for width in (64, 128, 192, 224)
          for offset in (-1, 0, 1)),
        gap - 1, gap, gap + 1, p - gap - 1, p - gap, p - 2, p - 1,
    )
    for a in values:
        for b in values:
            correct = carry_fault.reduced_subtract(a, b)
            vulnerable = carry_fault.vulnerable_subtract(a, b)
            trace = carry_fault.assembly_trace(a, b)
            registers = carry_fault.assembly_limb_trace(a, b)
            assert 0 <= correct < p
            assert 0 <= vulnerable < limb
            assert vulnerable % p == correct
            assert (vulnerable >= p) == carry_fault.carry_fault_triggered(a, b)
            assert trace.output == vulnerable
            assert trace.wrapped_difference == (a - b) % limb
            assert trace.borrow == (a < b)
            assert trace.correction_sum == trace.wrapped_difference + p
            assert trace.carry == (trace.correction_sum >= limb)
            assert trace.corrected_word == trace.correction_sum % limb
            assert (
                trace.selector_register
                == (
                    (carry_fault.REGISTER_MODULUS - 1 if trace.borrow else 0)
                    + int(trace.carry)
                )
                % carry_fault.REGISTER_MODULUS
            )
            assert (not trace.borrow and not trace.carry) == (vulnerable >= p)
            assert (
                carry_fault._join_limbs(registers.difference_limbs)
                == trace.wrapped_difference
            )
            assert (
                carry_fault._join_limbs(registers.corrected_limbs)
                == trace.corrected_word
            )
            assert registers.borrows[-1] == trace.borrow
            assert registers.carries[-1] == trace.carry
            assert registers.selector_register == trace.selector_register
            assert registers.output == trace.output
            assert all(
                0 <= word < carry_fault.REGISTER_MODULUS
                for word in registers.difference_limbs
            )
            assert all(
                0 <= word < carry_fault.REGISTER_MODULUS
                for word in registers.corrected_limbs
            )
    with pytest.raises(ValueError):
        carry_fault.vulnerable_subtract(p, 0)
    for a, b in ((p, 0), (0, p), (limb - 1, p), (p, limb - 1),
                 (limb - 1, limb - 1)):
        aggregate = carry_fault.assembly_trace_raw(a, b)
        registers = carry_fault.assembly_limb_trace_raw(a, b)
        assert aggregate.output == registers.output
        assert carry_fault.patched_subtract_raw(a, b) == (
            aggregate.corrected_word if a < b else aggregate.wrapped_difference
        )
    with pytest.raises(ValueError):
        carry_fault.assembly_trace_raw(limb, 0)


def test_p256_inline_double_propagates_upper_half_carry_fault():
    p, gap, limb = carry_fault.PRIME, carry_fault.CARRY_GAP, carry_fault.LIMB_MODULUS
    low = (gap - 1) // 2
    high = (gap + 1) // 2
    for value in (0, 1, p // 2, p - 1, p, p + low, p + high, limb - 1):
        trace = carry_fault.assembly_inline_double(value)
        doubled = 2 * value
        expected = doubled if doubled < p else (doubled - p) % limb
        assert trace.wrapped_double == doubled % limb
        assert trace.carry == (doubled >= limb)
        assert trace.attempted_subtraction == (trace.wrapped_double - p) % limb
        assert trace.borrow == (doubled < p)
        assert trace.output == expected
        if value < p:
            assert trace.output == doubled % p
    assert carry_fault.vulnerable_subtract(low, 0) == p + low
    assert carry_fault.vulnerable_subtract(high, 0) == p + high
    assert carry_fault.assembly_inline_double(p + low).output == p + 2 * low
    assert carry_fault.assembly_inline_double(p + high).output == 2 * high - gap
    assert (2 * high - gap) % p != (2 * high) % p
    with pytest.raises(ValueError):
        carry_fault.assembly_inline_double(limb)


def test_fault_attack_uses_official_traces_and_recovers_scalar():
    result = faults.solve()
    assert result.recovered == faults.SECRET
    assert not hasattr(result, "secret")
    oracle = faults.FaultOracle(faults.SECRET, faults.SECRET_BITS)
    assert not hasattr(oracle, "secret")
    assert not hasattr(oracle, "fault")
    with pytest.raises(ValueError, match="fixed length"):
        faults.FaultOracle(faults.SECRET, faults.SECRET_BITS - 1)
    with pytest.raises(ValueError, match="canonical"):
        faults.FaultOracle(faults.BASE_ORDER, faults.BASE_ORDER.bit_length())
    assert faults.coefficient_trace(58, 6)[-1] == (29, 29)
    assert faults.coefficient_trace(62, 6)[-1] == (31, 31)
    public = faults.WEIERSTRASS.scale(faults.BASE_POINT, faults.SECRET)
    with pytest.raises(RuntimeError, match="no discriminating point"):
        faults.recover(oracle, public, 2, offline_fallback=False)
    completed = faults.recover(
        faults.FaultOracle(faults.SECRET, faults.SECRET_BITS), public, 2
    )
    assert completed.recovered == faults.SECRET
    assert completed.used_offline_fallback
    assert completed.oracle_queries == 0

    alternate = 0xD3A5B79D13
    assert faults.MAX_CANDIDATE_X - 1 >= 123 * (1024 * 59)
    alternate_public = faults.WEIERSTRASS.scale(faults.BASE_POINT, alternate)
    alternate_result = faults.recover(
        faults.FaultOracle(alternate, alternate.bit_length()), alternate_public
    )
    assert alternate_result.recovered == alternate
    assert (alternate_result.oracle_queries, alternate_result.candidate_points) == (
        110,
        5574,
    )
    assert not alternate_result.used_offline_fallback


def test_fault_66_bounded_log_zero_and_nonzero_suffixes():
    from math import isqrt

    from Python.Set8.ec_bounded_log import (
        FirstBabyTable,
        bounded_log,
        integer_sqrt_manual,
        scale_manual,
    )

    for value in (0, 1, 2, 3, 4, 15, 16, 17, 2**31 - 1, 2**32):
        assert integer_sqrt_manual(value) == isqrt(value)

    assert bounded_log(faults.BASE_POINT, None, 127) == 0
    target = faults.WEIERSTRASS.scale(faults.BASE_POINT, 73)
    assert scale_manual(faults.BASE_POINT, -73) == faults.WEIERSTRASS.negate(target)
    with pytest.raises(ValueError, match="point on the curve"):
        scale_manual((0, 0), 1)
    assert bounded_log(faults.BASE_POINT, target, 127) == 73
    assert bounded_log(faults.BASE_POINT, target, 127, manual=True) == 73
    with patch(
        "Python.Set8.ec_bounded_log.isqrt",
        side_effect=AssertionError("manual route called the library square root"),
    ):
        assert bounded_log(faults.BASE_POINT, target, 127, manual=True) == 73
    table = FirstBabyTable(4)
    table.insert_first(None, 0)
    table.insert_first((0, 0), 1)
    table.insert_first((8, 0), 2)
    table.insert_first((0, 0), 9)
    assert [table.lookup(key) for key in (None, (0, 0), (8, 0), (16, 0))] == [
        0, 1, 2, None,
    ]
    full_table = FirstBabyTable(1)
    full_table.insert_first(None, 0)
    full_table.insert_first((0, 0), 1)
    assert full_table.lookup((8, 0)) is None
    with pytest.raises(OverflowError, match="full"):
        full_table.insert_first((8, 0), 2)
    with pytest.raises(ValueError, match="stated interval"):
        bounded_log(faults.BASE_POINT, target, 20)
    for secret in (1 << 31, (1 << 32) - 1):
        public = faults.WEIERSTRASS.scale(faults.BASE_POINT, secret)
        assert faults._complete_suffix((1,), 32, public, 32) == secret
    short_secret = 0xA5B
    short_public = faults.WEIERSTRASS.scale(faults.BASE_POINT, short_secret)
    assert (
        faults._complete_suffix((1,), 12, short_public, 32, manual=True) == short_secret
    )
    forced_manual = faults.recover(
        faults.FaultOracle(faults.SECRET, faults.SECRET_BITS),
        faults.WEIERSTRASS.scale(faults.BASE_POINT, faults.SECRET),
        max_candidate_x=2,
        offline_manual=True,
    )
    assert forced_manual.recovered == faults.SECRET
    assert forced_manual.used_offline_fallback and forced_manual.oracle_queries == 0


def test_fault_66_finite_probe_receipt_and_manual_sha256():
    from scripts.certify_fault66 import RECEIPT, verify

    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    verify(receipt)
    altered = json.loads(json.dumps(receipt))
    altered["stages"][0]["targeted"] ^= 1
    altered["stages"][0]["bit"] ^= 1
    with pytest.raises(AssertionError):
        verify(altered)
    assert faults.solve(manual=True) == faults.solve()


@pytest.fixture(scope="module")
def csharp_cli():
    root = Path(__file__).resolve().parents[1]
    subprocess.run(
        [
            "dotnet",
            "build",
            str(root / "CSharp" / "Cryptopals.Education.csproj"),
            "-c",
            "Release",
            "--no-restore",
        ],
        cwd=root,
        capture_output=True,
        check=True,
    )
    return ["dotnet", str(root / "CSharp/bin/Release/net10.0/Cryptopals.Education.dll")]


def test_results_match_independent_csharp_implementations(csharp_cli):
    c57, c58, c59, c60 = (
        subgroup.solve(),
        kangaroo.solve(),
        invalid_curve.solve(),
        twist.solve(),
    )
    c61, c62 = duplicate.solve(), biased.solve()
    c63, c64, c65, c66 = (
        repeated_gcm.solve(),
        truncated_gcm.solve(),
        extended_gcm.solve(),
        faults.solve(),
    )
    expected = {
        "challenge57": {
            "recovered": str(c57.recovered),
            "subgroups": len(c57.moduli),
            "moduli": [str(value) for value in c57.moduli],
            "residues": [str(value) for value in c57.residues],
        },
        "challenge58": {
            "vector20": str(c58.vector20),
            "vector40": str(c58.vector40),
            "recovered": str(c58.recovered),
            "moduli": [str(value) for value in c58.moduli],
            "residues": [str(value) for value in c58.residues],
        },
        "challenge59": {
            "recovered": str(c59.recovered),
            "subgroups": c59.subgroup_count,
        },
        "challenge60": {
            "recovered": str(c60.recovered),
            "base_sign_class": [str(value) for value in c60.recovered_class],
        },
        "challenge61": {
            "ecdsa_r": str(c61.signature[0]),
            "rsa_exponent": str(c61.forged_rsa.exponent),
        },
        "challenge62": {
            "recovered": str(c62.recovered),
            "signatures": len(c62.signatures),
        },
        "challenge63": {
            "h": f"{c63.recovered_key:032x}",
            "candidates": len(c63.candidates),
        },
        "challenge64": {
            "h": f"{c64.recovered:032x}",
            "rounds": c64.rounds,
            "rank": c64.final_rank,
        },
        "challenge65": {
            "forced_rows": c65.affine_attempt.forced_rows,
            "affine_rank": c65.affine_attempt.affine_rank,
            "forced_matrix_sha256": truncated_gcm.forced_matrix_sha256(),
            "tweak": str(c65.affine_attempt.tweak),
            "affine_accepted": c65.affine_attempt.accepted,
            "fallback": c65.used_fallback,
        },
        "challenge66": {
            "recovered": str(c66.recovered),
            "queries": c66.oracle_queries,
            "offline_fallback": c66.used_offline_fallback,
        },
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "8", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected
