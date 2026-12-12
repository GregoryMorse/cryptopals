"""Published vectors, independent verification, interval checks and language parity."""

import importlib
import json
import random
import subprocess
import sys
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa as independent_dsa
from cryptography.hazmat.primitives.asymmetric import padding as independent_padding
from cryptography.hazmat.primitives.asymmetric import rsa as independent_rsa
from cryptography.hazmat.primitives.asymmetric import utils

from Python.data import DATA
from Python.entropy import FixtureEntropy
from Python.Set5.arithmetic import invmod
from Python.Set5.Solution5_39 import RsaPublicKey
from Python.Set6 import Solution6_41 as blinding
from Python.Set6 import Solution6_42 as forgery
from Python.Set6 import Solution6_43 as small_nonce
from Python.Set6 import Solution6_44 as repeated
from Python.Set6 import Solution6_45 as tampering
from Python.Set6 import Solution6_46 as parity
from Python.Set6 import Solution6_47 as simple
from Python.Set6 import Solution6_48 as complete
from Python.Set6 import bleichenbacher as bb
from Python.Set6 import dsa, rsa


def test_official_dataset_manifest():
    manifest = json.loads((DATA / "set6-manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        content = (
            (DATA / f"{entry['challenge']}.txt").read_bytes().replace(b"\r\n", b"\n")
        )
        assert sha256(content).hexdigest() == entry["sha256"]
        assert len(content) == entry["bytes"]
        assert len(content.splitlines()) == entry["lines"]


@pytest.mark.parametrize("number", range(41, 49))
def test_published_challenge(number):
    module = importlib.import_module(f"Python.Set6.Solution6_{number}")
    assert getattr(module, f"challenge{number}")()


def test_crt_private_transform_for_every_small_rsa_residue():
    key = rsa.RsaKeyPair.from_primes(101, 107)
    for message in range(10807):
        assert key.private_transform(key.public.encrypt_int(message)) == message
        assert key.private_transform(message) == pow(message, key.private, 10807)


@pytest.mark.parametrize("manual", [False, True])
def test_rsa_rejects_odd_composite_factor(manual):
    # 101*107 evades the tiny-prime screen; the Miller–Rabin path rejects it.
    with pytest.raises(ValueError, match="Miller–Rabin"):
        rsa.RsaKeyPair.from_primes(101 * 107, 109, manual=manual)


@pytest.mark.parametrize("bits", [256, 768, 1024])
def test_fixture_crt_matches_independent_modular_power(bits):
    key = rsa.fixture_key(bits)
    assert key.public.modulus.bit_length() == bits and key.width == bits // 8
    rng = random.Random(bits)
    values = [0, 1, key.public.modulus - 1, key._p, key._q]
    values += [rng.randrange(key.public.modulus) for _ in range(20)]
    for value in values:
        assert key.private_transform(value) == pow(
            value, key.private, key.public.modulus
        )
    for value in (-1, key.public.modulus):
        with pytest.raises(ValueError):
            key.private_transform(value)


def test_replay_filter_and_public_only_blinding():
    key = rsa.RsaKeyPair.from_primes(101, 107)
    original = key.public.encrypt_int(42)
    oracle = blinding.ReplayProtectedOracle(key)
    assert oracle.decrypt_once(original) == 42
    with pytest.raises(ValueError, match="replay"):
        oracle.decrypt_once(original)
    seen = []

    def query(ciphertext):
        assert ciphertext != original
        seen.append(ciphertext)
        return oracle.decrypt_once(ciphertext)

    assert blinding.recover_plaintext(key.public, original, query) == 42
    assert len(seen) == 1 and oracle.queries == 2
    for multiplier in (1, 101, 107, key.public.modulus):
        with pytest.raises(ValueError):
            blinding.recover_plaintext(
                key.public, original, query, multiplier=multiplier
            )
    with pytest.raises(ValueError, match="distinct"):
        blinding.recover_plaintext(key.public, 0, query)


def test_manual_rsa_crt_fixture_replay_and_blinding_parity():
    key = rsa.fixture_key(1024)
    manual_key = rsa.fixture_key_manual(1024)
    assert manual_key.public == key.public
    rng = random.Random(641)
    values = [0, 1, key._p, key._q, key.public.modulus - 1]
    values += [rng.randrange(key.public.modulus) for _ in range(8)]
    for value in values:
        assert manual_key.private_transform_manual(value) == (
            key.private_transform(value)
        )
        assert manual_key.encode_block_manual(value) == key.encode_block(value)
    assert blinding.solve_manual() == blinding.solve() == blinding.MESSAGE
    small = rsa.RsaKeyPair.from_primes(101, 107)
    original = small.public.encrypt_int(42)
    for multiplier in (2, 3, 5):
        reference_oracle = blinding.ReplayProtectedOracle(small)
        manual_oracle = blinding.ReplayProtectedOracle(small, manual=True)
        assert reference_oracle.decrypt_once(original) == 42
        assert manual_oracle.decrypt_once(original) == 42
        with pytest.raises(ValueError, match="replay"):
            manual_oracle.decrypt_once(original)
        assert blinding.recover_plaintext(
            small.public, original, reference_oracle.decrypt_once,
            multiplier=multiplier,
        ) == blinding.recover_plaintext(
            small.public, original, manual_oracle.decrypt_once,
            multiplier=multiplier, manual=True,
        ) == 42
        assert reference_oracle.queries == manual_oracle.queries == 2
    for multiplier in (1, 101, 107, small.public.modulus):
        with pytest.raises(ValueError):
            blinding.recover_plaintext(
                small.public, original, lambda _: 0,
                multiplier=multiplier, manual=True,
            )
    with pytest.raises(ValueError, match="distinct"):
        blinding.recover_plaintext(small.public, 0, lambda _: 0, manual=True)


def test_forged_signature_and_strict_openssl_control():
    key = rsa.fixture_key(1024)
    public = independent_rsa.RSAPublicNumbers(
        key.public.exponent, key.public.modulus
    ).public_key()
    signed = forgery.sign(forgery.MESSAGE, key)
    signed_manual = forgery.sign_manual(forgery.MESSAGE, rsa.fixture_key_manual(1024))
    forged = forgery.solve()
    forged_manual = forgery.solve_manual()
    assert forgery.encoded_message(
        forgery.MESSAGE, key.width
    ) == forgery.encoded_message_manual(forgery.MESSAGE, key.width)
    assert signed == signed_manual
    assert forged == forged_manual
    assert forgery.strict_verify_manual(forgery.MESSAGE, signed_manual, key.public)
    assert forgery.vulnerable_verify_manual(forgery.MESSAGE, forged_manual, key.public)
    assert not forgery.strict_verify_manual(forgery.MESSAGE, forged_manual, key.public)
    assert not forgery.vulnerable_verify_manual(b"wrong", forged_manual, key.public)
    assert forged**3 < key.public.modulus
    assert forgery.strict_verify(forgery.MESSAGE, signed, key.public)
    assert forgery.vulnerable_verify(forgery.MESSAGE, forged, key.public)
    assert not forgery.vulnerable_verify(b"wrong", forged, key.public)
    assert not forgery.strict_verify(forgery.MESSAGE, forged, key.public)
    public.verify(
        key.encode_block(signed),
        forgery.MESSAGE,
        independent_padding.PKCS1v15(),
        hashes.SHA1(),
    )
    with pytest.raises(InvalidSignature):
        public.verify(
            key.encode_block(forged),
            forgery.MESSAGE,
            independent_padding.PKCS1v15(),
            hashes.SHA1(),
        )
    for invalid in (-1, key.public.modulus):
        assert not forgery.strict_verify(forgery.MESSAGE, invalid, key.public)
        assert not forgery.vulnerable_verify(forgery.MESSAGE, invalid, key.public)
        assert not forgery.strict_verify_manual(forgery.MESSAGE, invalid, key.public)
        assert not forgery.vulnerable_verify_manual(
            forgery.MESSAGE, invalid, key.public
        )
    with pytest.raises(ValueError):
        forgery.forge(forgery.MESSAGE, RsaPublicKey(key.public.modulus, 5))
    with pytest.raises(ValueError):
        forgery.forge_manual(forgery.MESSAGE, RsaPublicKey(key.public.modulus, 5))
    assert not forgery.strict_verify(forgery.MESSAGE, 1, RsaPublicKey(55))
    assert not forgery.strict_verify_manual(forgery.MESSAGE, 1, RsaPublicKey(55))


def independent_dsa_key(public):
    parameters = dsa.standard_parameters()
    domain = independent_dsa.DSAParameterNumbers(
        parameters.p, parameters.q, parameters.g
    )
    return independent_dsa.DSAPublicNumbers(public, domain).public_key()


def test_published_dsa_transcript_verified_independently():
    vector = dsa.challenge_vectors()["challenge43"]
    message = vector["message"].encode("ascii")
    public = int(vector["y_hex"], 16)
    independent_dsa_key(public).verify(
        utils.encode_dss_signature(vector["r"], vector["s"]), message, hashes.SHA1()
    )
    assert dsa.standard_parameters_manual() == dsa.standard_parameters()
    assert dsa.hash_integer_manual(message) == dsa.hash_integer(message)
    published_signature = dsa.DsaSignature(vector["r"], vector["s"])
    assert dsa.verify_manual(
        message, published_signature, dsa.standard_parameters_manual(), public
    )
    assert not dsa.verify_manual(
        b"wrong", published_signature, dsa.standard_parameters_manual(), public
    )
    assert small_nonce.solve_manual() == small_nonce.solve()
    private, nonce = small_nonce.solve()
    parameters = dsa.standard_parameters()
    assert pow(parameters.g, private, parameters.p) == public
    signature = dsa.DsaSignature(vector["r"], vector["s"])
    assert dsa.sign(message, parameters, private, nonce=nonce) == signature
    assert dsa.sign_manual(message, parameters, private, nonce=nonce) == signature
    assert small_nonce.private_hex_manual(private) == f"{private:x}".encode("ascii")
    assert small_nonce.recover_small_nonce_manual(
        message, signature, public
    ) == (private, nonce)
    with pytest.raises(ValueError):
        small_nonce.recover_small_nonce(message, signature, public, limit=nonce - 1)
    with pytest.raises(ValueError):
        small_nonce.recover_small_nonce_manual(
            message, signature, public, limit=nonce - 1
        )


def test_repeated_nonce_dataset_preserves_spaces_and_verifies_every_record():
    public = int(dsa.challenge_vectors()["challenge44"]["y_hex"], 16)
    verifier = independent_dsa_key(public)
    records = repeated.load_records()
    manual_records = repeated.load_records_manual()
    assert manual_records == records
    assert repeated.solve_manual() == repeated.solve()
    assert len(records) == 11 and any(r.message.endswith(b" ") for r in records)
    for record in records:
        assert dsa.hash_integer(record.message) == record.message_hash
        assert dsa.hash_integer_manual(record.message) == record.message_hash
        assert dsa.verify_manual(
            record.message, record.signature, dsa.standard_parameters_manual(), public
        )
        verifier.verify(
            utils.encode_dss_signature(record.signature.r, record.signature.s),
            record.message,
            hashes.SHA1(),
        )
    private, nonce, first, second = repeated.solve()
    parameters = dsa.standard_parameters()
    for index in (first, second):
        assert dsa.sign(records[index].message, parameters, private, nonce=nonce) == (
            records[index].signature
        )
        assert dsa.sign_manual(
            records[index].message, parameters, private, nonce=nonce
        ) == records[index].signature
    assert repeated.recover_repeated_nonce((records[0], records[0], *records), public)[
        :2
    ] == (private, nonce)
    assert repeated.recover_repeated_nonce_manual(
        (records[0], records[0], *records), public
    )[:2] == (private, nonce)
    with pytest.raises(ValueError):
        repeated.recover_repeated_nonce((records[0], records[0]), public)
    with pytest.raises(ValueError):
        repeated.recover_repeated_nonce_manual((records[0], records[0]), public)
    assert repeated.decimal_integer_manual(b"001234") == 1234
    with pytest.raises(ValueError):
        repeated.decimal_integer_manual(b"12x4")


def test_honest_dsa_and_parameter_signature_public_key_validation():
    parameters = dsa.standard_parameters()
    private = tampering.PRIVATE
    public = dsa.public_key(parameters, private)
    signature = dsa.sign(tampering.HELLO, parameters, private, nonce=271)
    assert dsa.verify(tampering.HELLO, signature, parameters, public)
    independent_dsa_key(public).verify(
        utils.encode_dss_signature(signature.r, signature.s),
        tampering.HELLO,
        hashes.SHA1(),
    )
    assert not dsa.verify(tampering.GOODBYE, signature, parameters, public)
    for generator in (0, 1, parameters.p, parameters.p + 1):
        invalid = replace(parameters, g=generator)
        with pytest.raises(ValueError):
            dsa.sign(tampering.HELLO, invalid, private, nonce=271)
        assert not dsa.verify(tampering.HELLO, signature, invalid, public)
    for r, s in ((0, 1), (1, 0), (parameters.q, 1), (1, parameters.q), (-1, 1)):
        assert not dsa.verify(
            tampering.HELLO, dsa.DsaSignature(r, s), parameters, public
        )
    for y in (0, 1, parameters.p - 1, parameters.p):
        assert not dsa.verify(tampering.HELLO, signature, parameters, y)
    for nonce in (0, -1, parameters.q):
        with pytest.raises(ValueError):
            dsa.sign(tampering.HELLO, parameters, private, nonce=nonce)


def test_parameter_tampering_is_hash_independent_in_vulnerable_mode():
    parameters = dsa.standard_parameters()
    public = dsa.public_key(parameters, tampering.PRIVATE)
    zero = replace(parameters, g=0)
    one = replace(parameters, g=parameters.p + 1)
    zero_signature = dsa.sign(
        tampering.HELLO, zero, tampering.PRIVATE, nonce=7, strict=False
    )
    assert zero_signature == dsa.sign_manual(
        tampering.HELLO, zero, tampering.PRIVATE, nonce=7, strict=False
    )
    assert tampering.solve_manual() == tampering.solve()
    assert zero_signature.r == 0
    magic = tampering.magic_signature(public, one, 13)
    assert magic.r and magic.s
    assert magic.r * invmod(magic.s, parameters.q) % parameters.q == 13
    for message in (tampering.HELLO, tampering.GOODBYE, b"", bytes(range(256))):
        assert dsa.verify(message, zero_signature, zero, public, strict=False)
        assert dsa.verify_manual(
            message, zero_signature, zero, public, strict=False
        )
        assert dsa.verify(message, magic, one, public, strict=False)
        assert dsa.verify_manual(message, magic, one, public, strict=False)
        assert not dsa.verify(message, magic, one, public)
        assert not dsa.verify_manual(message, magic, one, public)


def test_parity_recovers_every_small_rsa_residue_and_large_boundaries():
    for key in (rsa.RsaKeyPair.from_primes(5, 11), rsa.fixture_key(1024)):
        n = key.public.modulus
        values = range(55) if n == 55 else [0, 1, n // 2, n // 2 + 1, n - 2, n - 1]
        for message in values:
            oracle = parity.ParityOracle(key)
            recovered, queries = parity.recover_plaintext(
                key.public, key.public.encrypt_int(message), oracle.is_even
            )
            assert recovered == message and queries == oracle.queries
            manual_oracle = parity.ParityOracle(key, manual=True)
            manual, manual_queries = parity.recover_plaintext_manual(
                key.public, key.public.encrypt_int(message), manual_oracle.is_even
            )
            assert (manual, manual_queries) == (recovered, queries)
            assert manual_queries == manual_oracle.queries
            assert queries == n.bit_length() + 1
    assert parity.solve_manual() == parity.solve()
    with pytest.raises(ValueError, match="odd"):
        parity.recover_plaintext(RsaPublicKey(66), 1, lambda _: True)
    with pytest.raises(ValueError, match="odd"):
        parity.recover_plaintext_manual(RsaPublicKey(66), 1, lambda _: True)


def test_pkcs_padding_nonzero_string_boundaries_and_strict_separator():
    key = rsa.fixture_key(256)
    for message in (b"", b"\0\xff", b"x" * 21):
        block = rsa.pkcs1_v1_5_pad(message, key.width, FixtureEntropy(b"PKCS"))
        assert len(block) == key.width and block[:2] == b"\0\2"
        separator = block.find(b"\0", 2)
        assert separator >= 10 and all(block[2:separator])
        assert rsa.pkcs1_v1_5_unpad(block) == message
        assert rsa.pkcs1_v1_5_unpad_manual(block) == message
    for block in (b"", b"\0\2\1\0", b"\0\1" + b"\1" * 30, b"\0\2" + b"\1" * 30):
        with pytest.raises(ValueError):
            rsa.pkcs1_v1_5_unpad(block)
        with pytest.raises(ValueError):
            rsa.pkcs1_v1_5_unpad_manual(block)
    with pytest.raises(ValueError):
        rsa.pkcs1_v1_5_pad(b"x" * 22, key.width, FixtureEntropy())
    oracle = bb.Pkcs1PrefixOracle(key)
    b = 1 << (8 * (key.width - 2))
    for message, expected in (
        (2 * b - 1, False),
        (2 * b, True),
        (3 * b - 1, True),
        (3 * b, False),
    ):
        assert oracle.is_conforming(key.public.encrypt_int(message)) is expected
        manual_oracle = bb.Pkcs1PrefixOracle(key, manual=True)
        assert manual_oracle.is_conforming(
            key.public.encrypt_int(message)
        ) is expected
    with pytest.raises(ValueError):
        rsa.pkcs1_v1_5_unpad(key.encode_block(2 * b))


def test_interval_refinement_matches_exhaustive_candidate_enumeration():
    for b, n in ((2, 17), (5, 43), (10, 55)):
        for intervals in (
            [(2 * b, 3 * b - 1)],
            [(2 * b, 2 * b), (3 * b - 1, 3 * b - 1)],
        ):
            for s in range(1, 101):
                actual = {
                    m
                    for lower, upper in bb._refine(intervals, s, n, b)
                    for m in range(lower, upper + 1)
                }
                expected = {
                    m
                    for lower, upper in intervals
                    for m in range(lower, upper + 1)
                    if 2 * b <= m * s % n < 3 * b
                }
                assert actual == expected
                manual = {
                    m
                    for lower, upper in bb._refine(
                        intervals, s, n, b, manual=True
                    )
                    for m in range(lower, upper + 1)
                }
                assert manual == expected


def test_interval_union_merges_only_overlap_or_adjacency():
    intervals = [(10, 12), (1, 2), (3, 8), (7, 11), (20, 20)]
    assert bb.merge_intervals(intervals) == [(1, 12), (20, 20)]
    assert bb.merge_intervals_manual(intervals) == [(1, 12), (20, 20)]
    assert bb.merge_intervals([]) == []
    assert bb.merge_intervals_manual([]) == []
    with pytest.raises(ValueError):
        bb.merge_intervals([(2, 1)])
    with pytest.raises(ValueError):
        bb.merge_intervals_manual([(2, 1)])


def test_complete_case_exercises_blinding_and_multiple_intervals():
    message, queries, intervals, factor = complete.solve()
    assert message == complete.MESSAGE
    assert queries == 124069 and intervals == 3 and factor == 3
    assert complete.solve_manual() == (message, queries, intervals, factor)
    assert simple.solve() == simple.solve_manual() == (simple.MESSAGE, 81474, 2)


def test_complete_case_pratt_certificate_rejects_modified_factor():
    import json

    from Python.data import DATA

    entry = json.loads((DATA / "rsa-set6-fixtures.json").read_text(encoding="utf-8"))[
        "keys"
    ]["768"]
    p, q = int(entry["p_hex"], 16), int(entry["q_hex"], 16)
    assert rsa.verify_padding48_pratt(p, q)
    assert rsa.verify_padding48_pratt(p, q, manual=True)
    assert not rsa.verify_padding48_pratt(p + 2, q)
    assert not rsa.verify_padding48_pratt(p + 2, q, manual=True)


def test_general_lucas_certificate_checks_factorization_and_order():
    from Python.Set5.primality_certificate import LucasNode, verify_lucas_certificate

    valid = (LucasNode(101, 2, (2, 2, 5, 5)),)
    for manual in (False, True):
        assert verify_lucas_certificate((101,), valid, manual=manual)
        assert not verify_lucas_certificate((105,), valid, manual=manual)
        for malformed in (
            LucasNode(101, 4, (2, 2, 5, 5)),
            LucasNode(101, 2, (2, 5, 5)),
            LucasNode(101, 2, (2, 2, 25)),
        ):
            assert not verify_lucas_certificate((101,), (malformed,), manual=manual)


def test_padding_oracle_rejects_invalid_inputs_and_limits_false_oracle():
    public = rsa.fixture_key(256).public
    for value in (0, -1, public.modulus):
        with pytest.raises(ValueError):
            bb.recover_plaintext(
                public, value, lambda _: False, assume_conforming=False
            )
    with pytest.raises(ValueError, match="budget exhausted"):
        bb.recover_plaintext(
            public, 1, lambda _: False, assume_conforming=False, max_queries=3
        )
    with pytest.raises(ValueError, match="not PKCS"):
        bb.recover_plaintext(public, 1, lambda _: False, assume_conforming=True)


@pytest.mark.parametrize(
    ("p", "q", "exponent"),
    [
        (35184372088907, 35184372088961, 3),
        (2305843009213693951, 2147483647, 65537),
    ],
)
def test_padding_oracle_nonunit_ciphertext_recovers_without_query(
    p: int, q: int, exponent: int,
):
    public = rsa.RsaPublicKey(p * q, exponent)
    ciphertext = public.encrypt_int(p)

    def forbidden_oracle(_ciphertext: int) -> bool:
        raise AssertionError("Public factor recovery must not query the oracle")

    for manual in (False, True):
        trace = bb.BleichenbacherTrace()
        result = bb.recover_plaintext(
            public,
            ciphertext,
            forbidden_oracle,
            assume_conforming=False,
            manual=manual,
            trace=trace,
        )
        assert result == bb.BleichenbacherResult(p, 0, 0, 0, 1)
        assert trace.blinding_factor == 1
        assert not trace.bands and not trace.rounds


@pytest.fixture(scope="module")
def csharp_cli():
    root = Path(__file__).resolve().parents[1]
    subprocess.run(
        ["dotnet", "build", str(root / "CSharp"), "--no-restore"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    return ["dotnet", str(root / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll")]


@pytest.mark.parametrize("episode", [None, *(f"6.{n}" for n in range(41, 49))])
def test_cli_output_matches_python(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, "--set", "6", *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    expected = subprocess.run(
        [sys.executable, "-m", "Python.Set6", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )
    assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
        b"\r\n", b"\n"
    )


def test_complete_results_and_query_statistics_match_csharp(csharp_cli, tmp_path):
    private43, nonce43 = small_nonce.solve()
    private44, nonce44, first, second = repeated.solve()
    message47, queries47, intervals47 = simple.solve()
    message48, queries48, intervals48, factor = complete.solve()
    expected = {
        "challenge41": {"plaintext_hex": blinding.solve().hex()},
        "challenge42": {"signature_hex": f"{forgery.solve():x}"},
        "challenge43": {"private_hex": f"{private43:x}", "nonce": nonce43},
        "challenge44": {
            "private_hex": f"{private44:x}",
            "nonce": str(nonce44),
            "first": first,
            "second": second,
        },
        "challenge45": {"accepted": list(tampering.solve())},
        "challenge46": {"plaintext_hex": parity.solve().hex()},
        "challenge47": {
            "plaintext_hex": message47.hex(),
            "queries": queries47,
            "maximum_intervals": intervals47,
        },
        "challenge48": {
            "plaintext_hex": message48.hex(),
            "queries": queries48,
            "maximum_intervals": intervals48,
            "blinding_factor": str(factor),
        },
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "6", "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected


def test_csharp_full_self_checks(csharp_cli):
    subprocess.run(
        [*csharp_cli, "--set", "6", "--test"], capture_output=True, check=True
    )
