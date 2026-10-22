"""Published Set 5 examples, independent arithmetic checks and language parity."""

import hashlib
import hmac
import importlib
import itertools
import json
import random
import subprocess
import sys
from dataclasses import replace
from math import gcd, prod
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from Python import entropy as entropy_module
from Python.data import DATA
from Python.entropy import FixtureEntropy, SecureEntropy
from Python.Set5 import Solution5_33 as dh
from Python.Set5 import Solution5_34 as relay
from Python.Set5 import Solution5_35 as generator
from Python.Set5 import Solution5_36 as srp
from Python.Set5 import Solution5_37 as zero
from Python.Set5 import Solution5_38 as dictionary
from Python.Set5 import Solution5_39 as textbook
from Python.Set5 import Solution5_40 as broadcast
from Python.Set5 import arithmetic as ar
from Python.Set5 import sha256_manual as sha256_route


@pytest.mark.parametrize("number", range(33, 41))
def test_published_challenge(number):
    module = importlib.import_module(f"Python.Set5.Solution5_{number}")
    assert getattr(module, f"challenge{number}")()


def test_square_and_multiply_against_builtin_with_signed_bases():
    rng = random.Random(5301)
    for _ in range(500):
        base = rng.randrange(-(1 << 256), 1 << 256)
        exponent = rng.randrange(1 << 128)
        modulus = rng.randrange(1, 1 << 192)
        assert ar.modexp(base, exponent, modulus) == pow(base, exponent, modulus)
    assert ar.modexp(0, 0, 1) == 0
    assert ar.modexp(0, 0, 37) == 1
    for arguments in ((2, -1, 37), (2, 0, 0), (2, 3, -1)):
        with pytest.raises(ValueError):
            ar.modexp(*arguments)


def test_euclidean_algorithm_signed_bezout_and_inverse():
    for a, b in itertools.product(range(-32, 33), repeat=2):
        divisor, x, y = ar.extended_gcd(a, b)
        assert divisor == gcd(a, b) and a * x + b * y == divisor
    rng = random.Random(5391)
    for _ in range(200):
        a, modulus = rng.randrange(-(1 << 256), 1 << 256), rng.randrange(2, 1 << 128)
        if gcd(a, modulus) == 1:
            inverse = ar.invmod(a, modulus)
            assert 0 <= inverse < modulus
            assert inverse == pow(a, -1, modulus)
        else:
            with pytest.raises(ValueError):
                ar.invmod(a, modulus)
    assert ar.invmod(17, 3120) == 2753
    for arguments in ((6, 12), (1, 1), (1, 0), (1, -3)):
        with pytest.raises(ValueError):
            ar.invmod(*arguments)


@pytest.mark.parametrize("degree", [1, 2, 3, 4, 7, 17, 64, 1024])
def test_integer_newton_root_exact_and_adjacent_large_powers(degree):
    for root in (0, 1, 2, 3, 13, (1 << 256) + 123):
        power = root**degree
        assert ar.integer_root(power, degree) == root
        if root:
            assert ar.integer_root(power - 1, degree) == root - 1
        if degree > 1 and root:
            assert ar.integer_root(power + 1, degree) == root
    rng = random.Random(degree)
    for _ in range(30):
        value = rng.randrange(1 << 256)
        root = ar.integer_root(value, degree)
        assert root**degree <= value < (root + 1) ** degree
    for value, exponent in ((-1, 3), (8, 0), (8, -3)):
        with pytest.raises(ValueError):
            ar.integer_root(value, exponent)


def test_unsigned_encodings_are_unambiguous_and_rejection_sampling_retries():
    assert ar.encode_integer(0) == b"\0"
    assert ar.encode_integer(128) == b"\x80"
    assert ar.encode_integer(256) == b"\x01\0"
    for value in [0, 1, 127, 128, 255, 256, 1 << 1535]:
        assert int.from_bytes(ar.encode_integer(value), "big") == value
        assert ar.encode_integer_manual(value) == ar.encode_integer(value)
        assert ar.decode_integer_manual(ar.encode_integer_manual(value)) == value
    assert ar.encode_fields(1, 512) != ar.encode_fields(258, 0)
    assert ar.encode_fields(1, 512) == b"\0\0\0\x01\x01\0\0\0\x02\x02\0"
    with pytest.raises(ValueError):
        ar.encode_integer(-1)

    class ScriptedEntropy:
        values = iter([b"\xff", b"\x03", b"\x01"])
        calls = 0

        def bytes(self, count):
            assert count == 1
            self.calls += 1
            return next(self.values)

    source = ScriptedEntropy()
    assert ar.random_below(3, source) == 1 and source.calls == 3
    assert ar.random_below(1, FixtureEntropy(b"one")) == 0
    for bound in (1, 3, 37, dh.P, 1 << 1024):
        assert ar.random_below_manual(bound, FixtureEntropy(b"manual sampling")) == (
            ar.random_below(bound, FixtureEntropy(b"manual sampling"))
        )
    class WideScriptedEntropy:
        def __init__(self):
            self.blocks = iter([b"\x01" + bytes(128), bytes(128) + b"\xab"])
            self.calls = 0

        def bytes(self, count):
            assert count == 129
            self.calls += 1
            return next(self.blocks)

    for sample in (ar.random_below, ar.random_below_manual):
        wide_source = WideScriptedEntropy()
        assert sample(1 << 1024, wide_source) == 0xAB
        assert wide_source.calls == 2
    with pytest.raises(ValueError):
        ar.random_below(0, source)


def test_secure_below_uses_the_explicit_bounded_sampler(monkeypatch):
    draws = iter([b"\xff" * 4, b"\0\0\0\x04"])
    monkeypatch.setattr(
        entropy_module.secrets, "token_bytes", lambda count: next(draws)
    )
    assert SecureEntropy().below(3) == 1

    monkeypatch.setattr(
        entropy_module.secrets, "token_bytes", lambda count: b"\xff" * 4
    )
    with pytest.raises(RuntimeError, match="reliability budget"):
        SecureEntropy().below(3)


@pytest.mark.parametrize("message", [b"", b"\0", bytes(range(256)), b"\xff" * 49])
def test_honest_dh_echo_and_private_participant_state(message):
    result = relay.fixture_exchange(message=message)
    assert result.bob_received == result.echoed == message
    assert result.intercepted == ()
    assert result.request.iv != result.reply.iv
    alice = dh.DhParticipant(private=17, entropy=FixtureEntropy(b"Alice"))
    bob = dh.DhParticipant(private=29, entropy=FixtureEntropy(b"Bob"))
    with pytest.raises(ValueError):
        alice.seal(message)
    alice.accept_peer(bob.public)
    bob.accept_peer(alice.public)
    request = alice.seal(message)
    reply = bob.seal(message)
    assert bob.open(request) == message
    assert alice.open(reply) == message
    manual_alice = dh.DhParticipant(
        private=17, entropy=FixtureEntropy(b"Alice"), manual=True
    )
    manual_bob = dh.DhParticipant(
        private=29, entropy=FixtureEntropy(b"Bob"), manual=True
    )
    manual_alice.accept_peer(manual_bob.public)
    manual_bob.accept_peer(manual_alice.public)
    manual_request = manual_alice.seal(message)
    manual_reply = manual_bob.seal(message)
    assert manual_request == request and manual_reply == reply
    assert manual_bob.open(manual_request) == message
    assert manual_alice.open(manual_reply) == message
    with pytest.raises(ValueError):
        alice.accept_peer(bob.public)


@pytest.mark.parametrize("message", [b"", b"\0\xff\x80", bytes(range(256))])
def test_public_key_relay_intercepts_both_directions_from_public_zero(message):
    result = relay.fixture_exchange(relay.PublicKeyMitm(), message=message)
    assert result.bob_received == result.echoed == message
    assert result.intercepted == (message, message)
    manual = relay.fixture_exchange(
        relay.PublicKeyMitm(manual=True), message=message, manual=True
    )
    assert manual == result
    assert dh.open_packet_manual(manual.request, dh.session_key_manual(0)) == message
    assert dh.open_packet(result.request, dh.session_key(0)) == message
    assert dh.open_packet(result.reply, dh.session_key(0)) == message
    with pytest.raises(ValueError):
        relay.fixture_exchange(relay.PublicKeyMitm(), hardened=True)
    with pytest.raises(ValueError):
        relay.fixture_exchange(
            relay.PublicKeyMitm(manual=True), hardened=True, manual=True
        )


@pytest.mark.parametrize(
    "injected,a,b", list(itertools.product(["one", "p", "minus"], [1, 2], [1, 2]))
)
def test_generator_relay_preserves_distinct_alice_and_bob_views(injected, a, b):
    g = {"one": 1, "p": dh.P, "minus": dh.P - 1}[injected]
    message = bytes(range(256)) + bytes([a, b])
    attacker = generator.GeneratorMitm(g, entropy=FixtureEntropy(b"DH relay"))
    result = relay.fixture_exchange(
        attacker, alice_private=a, bob_private=b, message=message
    )
    manual = relay.fixture_exchange(
        generator.GeneratorMitm(
            g, entropy=FixtureEntropy(b"DH relay"), manual=True
        ),
        alice_private=a,
        bob_private=b,
        message=message,
        manual=True,
    )
    assert manual == result
    alice_secret = pow(pow(g, b, dh.P), a, dh.P)
    bob_secret = 0 if injected == "p" else 1
    assert result.echoed == result.bob_received == message
    assert result.intercepted == (message, message)
    # The original request and reply belong to different endpoints' keys.
    assert dh.open_packet(result.request, dh.session_key(alice_secret)) == message
    assert dh.open_packet(result.reply, dh.session_key(bob_secret)) == message
    if injected == "minus" and a == b == 1:
        assert alice_secret != bob_secret
        with pytest.raises(ValueError):
            dh.open_packet(result.request, dh.session_key(bob_secret))


def test_group_validation_and_zero_exponent_distinction():
    assert dh.P.bit_length() == 1536
    assert dh.shared_secret(dh.DhGroup(37, 5), 17, 29)[2] == 19
    assert dh.shared_secret(dh.DhGroup(37, 5), 0, 29)[2] == 1
    assert dh.solve()[1] == pow(2, dh.LARGE_A * dh.LARGE_B, dh.P)
    for g in (1, dh.P, dh.P - 1):
        with pytest.raises(ValueError):
            relay.fixture_exchange(generator.GeneratorMitm(g), hardened=True)
    for value in (-1, 0, 1, dh.P - 1, dh.P, 2 * dh.P):
        participant = dh.DhParticipant(private=17, hardened=True)
        with pytest.raises(ValueError):
            participant.accept_peer(value)
    for arguments in ((2, 2), (37, -1), (37, 38)):
        with pytest.raises(ValueError):
            dh.DhGroup(*arguments)
    for exponent in (0, -1, dh.P):
        with pytest.raises(ValueError):
            dh.DhParticipant(private=exponent)


@pytest.mark.parametrize("length", [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 256])
def test_manual_sha256_padding_and_digest_against_fips_reference(length):
    message = bytes((index * 37 + 11) % 256 for index in range(length))
    assert sha256_route.digest(message) == hashlib.sha256(message).digest()
    assert (length + len(sha256_route.padding(length))) % 64 == 0
    assert len(sha256_route.digest(message)) == 32


def test_manual_sha256_and_hmac_published_vectors():
    assert sha256_route.digest(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )
    # RFC 4231 test case 1, including the HMAC key normalization route.
    assert sha256_route.hmac_digest(bytes([0x0B]) * 20, b"Hi There").hex() == (
        "b0344c61d8db38535ca8afceaf0bf12b"
        "881dc200c9833da726e9376c2e32cff7"
    )
    for key_length in (0, 1, 20, 64, 65, 131):
        key = bytes((index * 13) % 256 for index in range(key_length))
        for message in (b"", b"a", bytes(range(256))):
            assert sha256_route.hmac_digest(key, message) == hmac.digest(
                key, message, "sha256"
            )
    with pytest.raises(ValueError):
        sha256_route.padding(1 << 61)


def test_manual_srp_encodings_and_sessions_match_reference():
    rng = random.Random(5360)
    for _ in range(300):
        values = tuple(rng.getrandbits(rng.randrange(1, 2049)) for _ in range(2))
        assert ar.encode_fields_manual(*values) == ar.encode_fields(*values)
    for password in ("", srp.PASSWORD, "数学 🔑", "café\0pass", "a" * 129):
        assert ar.encode_utf8_manual(password) == password.encode("utf-8")
        salt = bytes(range(16))
        assert srp.password_exponent_manual(salt, password) == srp.password_exponent(
            salt, password
        )
        registration = srp.register("education", password, salt=salt, manual=True)
        reference = srp.register("education", password, salt=salt)
        assert registration == reference
        server = srp.SrpServer(registration, private=379, manual=True)
        client = srp.SrpClient("education", password, private=271, manual=True)
        session = server.begin(client.hello)
        proof = client.respond(session.challenge)
        reference_server = srp.SrpServer(reference, private=379)
        reference_client = srp.SrpClient("education", password, private=271)
        reference_session = reference_server.begin(reference_client.hello)
        assert session.challenge == reference_session.challenge
        assert proof == reference_client.respond(reference_session.challenge)
        assert session.verify(proof) and reference_session.verify(proof)
        assert not session.verify(proof)
        wrong = srp.SrpClient("education", password + "!", private=271, manual=True)
        wrong_session = server.begin(wrong.hello)
        assert not wrong_session.verify(wrong.respond(wrong_session.challenge))
    for invalid in ("\ud800", "\udc00"):
        with pytest.raises(ValueError):
            ar.encode_utf8_manual(invalid)


@pytest.mark.parametrize(
    "password", ["", "correct horse battery staple", "数学 🔑", "café\0pass"]
)
def test_srp_proves_password_with_one_use_sessions(password):
    registration = srp.register("education", password, salt=bytes(range(16)))
    server = srp.SrpServer(registration, private=379)
    client = srp.SrpClient("education", password, private=271)
    session = server.begin(client.hello)
    proof = client.respond(session.challenge)
    assert session.verify(proof) and not session.verify(proof)
    with pytest.raises(ValueError):
        client.respond(session.challenge)
    failed = server.begin(client.hello)
    assert not failed.verify(b"") and not failed.verify(proof)
    wrong = srp.SrpClient("education", password + "!", private=271)
    wrong_session = server.begin(wrong.hello)
    assert not wrong_session.verify(wrong.respond(wrong_session.challenge))
    with pytest.raises(ValueError):
        server.begin(srp.SrpHello("unknown", client.hello.public))


def test_srp_sessions_are_independent_and_fresh():
    registration = srp.register(
        srp.IDENTITY, srp.PASSWORD, entropy=FixtureEntropy(b"SRP registration")
    )
    server = srp.SrpServer(registration, entropy=FixtureEntropy(b"SRP fresh server"))
    first = srp.SrpClient(
        srp.IDENTITY, srp.PASSWORD, entropy=FixtureEntropy(b"SRP first")
    )
    second = srp.SrpClient(
        srp.IDENTITY, srp.PASSWORD, entropy=FixtureEntropy(b"SRP second")
    )
    first_session, second_session = (
        server.begin(first.hello),
        server.begin(second.hello),
    )
    first_proof, second_proof = (
        first.respond(first_session.challenge),
        second.respond(second_session.challenge),
    )
    assert first.hello.public != second.hello.public
    assert first_session.challenge.public != second_session.challenge.public
    assert first_proof != second_proof
    assert second_session.verify(second_proof)
    assert first_session.verify(first_proof)
    # A proof for a previous session does not authenticate a new ephemeral challenge.
    third = srp.SrpClient(srp.IDENTITY, srp.PASSWORD, private=271)
    assert not server.begin(third.hello).verify(first_proof)


@pytest.mark.parametrize("value", [0, dh.P, 2 * dh.P, 5 * dh.P, dh.P**2])
def test_srp_zero_key_for_true_multiples_of_modulus(value):
    server = srp.fixture_server()
    assert zero.authenticate_without_password(server.begin, srp.IDENTITY, value)
    manual_server = srp.fixture_server(manual=True)
    assert zero.authenticate_without_password(
        manual_server.begin, srp.IDENTITY, value, manual=True
    )
    hardened = srp.fixture_server(hardened=True)
    with pytest.raises(ValueError):
        zero.authenticate_without_password(hardened.begin, srp.IDENTITY, value)
    with pytest.raises(ValueError):
        zero.authenticate_without_password(
            srp.fixture_server(hardened=True, manual=True).begin,
            srp.IDENTITY, value, manual=True
        )


def test_srp_zero_key_negative_control_and_invalid_messages():
    server = srp.fixture_server()
    assert not zero.authenticate_without_password(server.begin, srp.IDENTITY, dh.P + 1)
    assert not zero.authenticate_without_password(
        srp.fixture_server(manual=True).begin, srp.IDENTITY, dh.P + 1, manual=True
    )
    for value in (0, dh.P, -1):
        client = srp.SrpClient(srp.IDENTITY, srp.PASSWORD, private=271)
        with pytest.raises(ValueError):
            client.respond(srp.SrpChallenge(bytes(16), value))
    with pytest.raises(ValueError):
        srp.register("", srp.PASSWORD)
    with pytest.raises(ValueError):
        srp.register(srp.IDENTITY, srp.PASSWORD, salt=b"short")
    with pytest.raises(ValueError):
        server.begin(srp.SrpHello(srp.IDENTITY, -1))


@pytest.mark.parametrize("password", ["", srp.PASSWORD, "数学 🔑"])
def test_simplified_srp_honest_and_dictionary_chosen_challenge(password):
    registration = srp.register("dictionary", password, salt=bytes(range(16)))
    server = dictionary.SimpleSrpServer(registration, private=379, scrambling=1234567)
    client = dictionary.SimpleSrpClient("dictionary", password, private=271)
    session = server.begin(client.hello)
    proof = client.respond(session.challenge)
    assert session.verify(proof) and not session.verify(proof)
    for b, u in [(1, 1), (7, 13), (379, 1234567)]:
        attacker = dictionary.DictionaryServer(
            private=b, scrambling=u, salt=bytes(range(16))
        )
        capture = attacker.capture(
            dictionary.SimpleSrpClient("dictionary", password, private=271)
        )
        # Only captured public hello, server challenge and client proof are supplied.
        assert attacker.recover(capture, ["wrong", password, password]) == (password,)
        assert attacker.recover(capture, ["wrong"]) == ()
        assert attacker.recover(capture, []) == ()
        with pytest.raises(ValueError):
            attacker.recover(
                replace(
                    capture, challenge=replace(capture.challenge, scrambling=u + 1)
                ),
                [password],
            )


@pytest.mark.parametrize("password", ["", srp.PASSWORD, "数学 🔑", "café\0pass"])
def test_manual_simplified_srp_and_dictionary_match_reference(password):
    salt = bytes(range(16))
    reference_registration = srp.register("dictionary", password, salt=salt)
    manual_registration = srp.register(
        "dictionary", password, salt=salt, manual=True
    )
    assert manual_registration == reference_registration
    reference_server = dictionary.SimpleSrpServer(
        reference_registration, private=379, scrambling=1234567
    )
    manual_server = dictionary.SimpleSrpServer(
        manual_registration, private=379, scrambling=1234567, manual=True
    )
    reference_client = dictionary.SimpleSrpClient("dictionary", password, private=271)
    manual_client = dictionary.SimpleSrpClient(
        "dictionary", password, private=271, manual=True
    )
    reference_session = reference_server.begin(reference_client.hello)
    manual_session = manual_server.begin(manual_client.hello)
    assert reference_session.challenge == manual_session.challenge
    proof = reference_client.respond(reference_session.challenge)
    assert manual_client.respond(manual_session.challenge) == proof
    assert reference_session.verify(proof) and manual_session.verify(proof)
    assert not manual_session.verify(proof)
    for b, u in ((1, 1), (7, 13), (379, 1234567)):
        reference_attacker = dictionary.DictionaryServer(
            private=b, scrambling=u, salt=salt
        )
        manual_attacker = dictionary.DictionaryServer(
            private=b, scrambling=u, salt=salt, manual=True
        )
        reference_capture = reference_attacker.capture(
            dictionary.SimpleSrpClient("dictionary", password, private=271)
        )
        manual_capture = manual_attacker.capture(
            dictionary.SimpleSrpClient(
                "dictionary", password, private=271, manual=True
            )
        )
        assert manual_capture == reference_capture
        words = ("wrong", password, password, "also wrong")
        assert reference_attacker.recover(reference_capture, words) == (password,)
        assert manual_attacker.recover(manual_capture, words) == (password,)
        assert manual_attacker.recover(manual_capture, ("wrong",)) == ()
        with pytest.raises(ValueError):
            manual_attacker.recover(
                replace(manual_capture, challenge=replace(
                    manual_capture.challenge, scrambling=u + 1
                )), words
            )


def test_simplified_srp_rejects_invalid_challenges_and_consumes_attempt():
    for challenge in (
        dictionary.SimpleChallenge(bytes(16), 0, 1),
        dictionary.SimpleChallenge(bytes(16), dh.P, 1),
        dictionary.SimpleChallenge(bytes(16), 2, 0),
        dictionary.SimpleChallenge(bytes(16), 2, 1 << 128),
        dictionary.SimpleChallenge(b"short", 2, 1),
    ):
        client = dictionary.SimpleSrpClient("dictionary", "password", private=271)
        with pytest.raises(ValueError):
            client.respond(challenge)
        with pytest.raises(ValueError):
            client.respond(dictionary.SimpleChallenge(bytes(16), 2, 1))


@pytest.mark.parametrize(
    "composite",
    [0, 1, 4, 561, 1105, 1729, 3215031751, 341550071728321, 3825123056546413051],
)
def test_miller_rabin_rejects_composites_and_strong_pseudoprimes(composite):
    assert not ar.is_probable_prime(composite)


def test_pari_gp_exact_reference_protocol(monkeypatch):
    from types import SimpleNamespace

    from Python.Set5 import pari_gp

    calls = []

    def gp_reply(arguments, **kwargs):
        calls.append((arguments, kwargs))
        proven = "isprime(101," in kwargs["input"] or "isprime(107," in kwargs["input"]
        return SimpleNamespace(returncode=0, stdout="1\n" if proven else "0\n")

    monkeypatch.setattr(pari_gp.subprocess, "run", gp_reply)
    assert pari_gp.is_prime_proven(101)
    assert not pari_gp.is_prime_proven(561)
    assert not pari_gp.is_prime_proven(1)
    key = textbook.RsaPrivateKey.from_primes(101, 107, prove_with_pari_gp=True)
    assert key.decrypt_int(key.public.encrypt_int(42)) == 42
    with pytest.raises(ValueError, match="accepted prime factors"):
        textbook.RsaPrivateKey.from_primes(101, 561, prove_with_pari_gp=True)
    assert len(calls) == 6
    assert calls[0][0] == ["gp", "-q", "-f"]
    assert calls[0][1]["input"] == "print(isprime(101, 0));\nquit();\n"
    monkeypatch.setattr(
        pari_gp.subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="probably\n"),
    )
    with pytest.raises(RuntimeError, match="valid decision"):
        pari_gp.is_prime_proven(101)


def test_pari_gp_exact_reference_when_installed():
    from shutil import which

    from Python.Set5.pari_gp import is_prime_proven

    if which("gp") is None:
        pytest.skip("PARI/GP is not installed")
    assert is_prime_proven(101)
    assert not is_prime_proven(561)
    key = textbook.RsaPrivateKey.from_primes(101, 107, prove_with_pari_gp=True)
    assert key.decrypt_int(key.public.encrypt_int(42)) == 42


def test_primality_small_domain_and_generated_key_bit_lengths():
    for value in range(2, 2000):
        reference = all(
            value % divisor for divisor in range(2, ar.integer_root(value, 2) + 1)
        )
        assert ar.is_probable_prime(value) == reference
    assert ar.is_probable_prime((1 << 61) - 1)
    for bits in (16, 32, 48, 65):
        prime = ar.generate_prime(
            bits, entropy=FixtureEntropy(f"prime {bits}".encode())
        )
        assert prime.bit_length() == bits and gcd(prime - 1, 3) == 1
        assert ar.is_probable_prime(
            prime, entropy=FixtureEntropy(b"independent witnesses")
        )
    generated = textbook.RsaPrivateKey.generate(
        bits=96, entropy=FixtureEntropy(b"RSA generation")
    )
    assert generated.public.modulus.bit_length() == 96
    assert generated.decrypt_int(generated.public.encrypt_int(42)) == 42
    for arguments in [(15, 3), (32, 2), (32, 1)]:
        with pytest.raises(ValueError):
            ar.generate_prime(arguments[0], exponent=arguments[1])
    with pytest.raises(ValueError):
        ar.is_probable_prime(101, rounds=0)


def test_whole_challenge_primality_round_allocation():
    from Python.reliability import primality_rounds_for_tests

    rounds = primality_rounds_for_tests(1 << 27, error_bits=133)
    assert rounds == 80
    assert (1 << 27) * (1 << 133) <= 1 << (2 * rounds)


def test_openssl_fixtures_validate_independently_as_rsa_private_keys():
    fixture = json.loads((DATA / "rsa-set5-fixtures.json").read_text(encoding="utf-8"))
    primes = []
    for index, entry in enumerate(fixture["keys"]):
        p, q = int(entry["p_hex"], 16), int(entry["q_hex"], 16)
        primes.extend([p, q])
        assert p.bit_length() == q.bit_length() == 256 and p % 3 == q % 3 == 2
        n, e = p * q, 3
        d = pow(e, -1, (p - 1) * (q - 1))
        # cryptography/OpenSSL independently checks private-key mathematical validity.
        numbers = rsa.RSAPrivateNumbers(
            p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, n)
        )
        assert (
            numbers.private_key().public_key().public_numbers().n
            == textbook.fixture_key(index).public.modulus
        )
    assert len(set(primes)) == 6


def test_textbook_rsa_every_residue_including_nonunits():
    key = textbook.RsaPrivateKey.from_primes(101, 107)
    for message in range(10807):
        ciphertext = key.public.encrypt_int(message)
        assert ciphertext == pow(message, 3, 10807)
        assert key.decrypt_int(ciphertext) == message
    for message in (0, 1, 101, 107, 10806):
        assert key.decrypt_int(key.public.encrypt_int(message)) == message


@pytest.mark.parametrize(
    "message",
    [b"", b"\0", b"\0\0", b"\0\0\x80\xff", bytes(range(32)), textbook.MESSAGE],
)
def test_rsa_unsigned_byte_encoding_preserves_length_and_leading_zeros(message):
    key = textbook.fixture_key()
    encrypted = key.public.encrypt_bytes(message)
    assert encrypted.length == len(message)
    assert key.decrypt_bytes(encrypted) == message


def test_rsa_manual_fixture_byte_and_prime_routes_match_reference():
    reference = textbook.fixture_key()
    manual = textbook.fixture_key_manual()
    assert reference.public == manual.public
    assert textbook.solve_manual() == textbook.solve()
    for message in (b"", b"\0", b"\0\0", b"\0\0\x80\xff", textbook.MESSAGE):
        ciphertext = manual.public.encrypt_bytes_manual(message)
        assert ciphertext == reference.public.encrypt_bytes(message)
        assert manual.decrypt_bytes_manual(ciphertext) == reference.decrypt_bytes(
            ciphertext
        ) == message
    for value in (2, 3, 5, 101, 107, 341550071728321, 3825123056546413051):
        assert ar.is_probable_prime(value, manual=True) == ar.is_probable_prime(value)
    for bits in (32, 48):
        seed = b"RSA prime manual" + bytes([bits])
        assert ar.generate_prime(bits, entropy=FixtureEntropy(seed), manual=True) == (
            ar.generate_prime(bits, entropy=FixtureEntropy(seed))
        )
    reference_generated = textbook.RsaPrivateKey.generate(
        bits=96, entropy=FixtureEntropy(b"RSA generation")
    )
    manual_generated = textbook.RsaPrivateKey.generate(
        bits=96, entropy=FixtureEntropy(b"RSA generation"), manual=True
    )
    assert manual_generated.public == reference_generated.public
    for key in (reference_generated, manual_generated):
        for message in (b"", b"\0\0A", b"Hello"):
            assert (
                key.decrypt_bytes_manual(key.public.encrypt_bytes_manual(message))
                == message
            )
    for p, q, exponent in ((101, 101, 3), (100, 107, 3), (101, 109, 3), (101, 107, 2)):
        with pytest.raises(ValueError):
            textbook.RsaPrivateKey.from_primes(
                p, q, exponent=exponent, manual=True
            )


def test_rsa_rejects_ambiguous_invalid_parameters_and_out_of_range_inputs():
    key = textbook.fixture_key()
    for value in (-1, key.public.modulus, key.public.modulus + 1):
        with pytest.raises(ValueError):
            key.public.encrypt_int(value)
        with pytest.raises(ValueError):
            key.decrypt_int(value)
    for record in (
        textbook.RsaCiphertext(-1, 0),
        textbook.RsaCiphertext(65, 0),
        textbook.RsaCiphertext(0, key.public.encrypt_int(1)),
    ):
        with pytest.raises(ValueError):
            key.decrypt_bytes(record)
    with pytest.raises(ValueError):
        key.public.encrypt_bytes(bytes(65))
    for p, q, e in [(101, 101, 3), (100, 107, 3), (101, 109, 3), (101, 107, 2)]:
        with pytest.raises(ValueError):
            textbook.RsaPrivateKey.from_primes(p, q, exponent=e)
    with pytest.raises(ValueError):
        textbook.RsaPrivateKey.generate(bits=63)


def test_crt_reconstructs_every_residue_and_official_reduction_erratum():
    for value in range(385):
        assert (
            broadcast.chinese_remainder([value % 5, value % 7, value % 11], [5, 7, 11])
            == value
        )
    # Three residues of 2^3: the unreduced formula is 8 + 7*(5*7*11).
    raw = sum(
        c * (385 // n) * pow(385 // n, -1, n)
        for c, n in zip([3, 1, 8], [5, 7, 11], strict=True)
    )
    assert raw == 2703
    assert ar.integer_root(raw) == 13
    assert broadcast.chinese_remainder([3, 1, 8], [5, 7, 11]) == 8
    assert (
        broadcast.recover_broadcast(
            tuple(
                broadcast.Broadcast(textbook.RsaPublicKey(n), c)
                for n, c in [(5, 3), (7, 1), (11, 8)]
            )
        )
        == 2
    )


def test_manual_broadcast_crt_and_exact_cube_match_reference():
    for value in range(385):
        residues = [value % modulus for modulus in (5, 7, 11)]
        assert broadcast.chinese_remainder_manual(residues, (5, 7, 11)) == (
            broadcast.chinese_remainder(residues, (5, 7, 11))
        ) == value
    records = broadcast.fixture_broadcast()
    manual_records = broadcast.fixture_broadcast_manual()
    assert manual_records == records
    assert broadcast.recover_broadcast_manual(manual_records) == (
        broadcast.recover_broadcast(records)
    )
    assert broadcast.solve_manual() == broadcast.solve() == broadcast.MESSAGE
    bad_records = (
        (), records[:2], records + records[:1],
        (replace(records[0], public=replace(records[0].public, exponent=5)),
         *records[1:]),
    )
    for malformed in bad_records:
        with pytest.raises(ValueError):
            broadcast.recover_broadcast_manual(malformed)
    for residues, moduli in (
        ([], []), ([1], []), ([1, 1], [6, 9]),
        ([5], [5]), ([-1], [5]), ([0], [1]),
    ):
        with pytest.raises(ValueError):
            broadcast.chinese_remainder_manual(residues, moduli)
    non_cube = tuple(
        broadcast.Broadcast(textbook.RsaPublicKey(n), 9 % n)
        for n in (5, 7, 11)
    )
    with pytest.raises(ValueError):
        broadcast.recover_broadcast_manual(non_cube)


def test_broadcast_uses_independent_wrapped_ciphertexts_and_public_records_only():
    records = broadcast.fixture_broadcast()
    value = int.from_bytes(broadcast.MESSAGE, "big")
    assert len({record.public.modulus for record in records}) == 3
    assert all(value < record.public.modulus < value**3 for record in records)
    assert value**3 < prod(record.public.modulus for record in records)
    assert all(
        record.ciphertext == pow(value, 3, record.public.modulus) for record in records
    )
    assert broadcast.recover_broadcast(records) == value


@pytest.mark.parametrize(
    "residues,moduli",
    [([], []), ([1], []), ([1, 1], [6, 9]), ([5], [5]), ([-1], [5]), ([0], [1])],
)
def test_crt_rejects_invalid_systems(residues, moduli):
    with pytest.raises(ValueError):
        broadcast.chinese_remainder(residues, moduli)


def test_broadcast_rejects_wrong_exponent_wrong_count_and_non_cube():
    records = broadcast.fixture_broadcast()
    for malformed in (
        (),
        records[:2],
        records + records[:1],
        (
            replace(records[0], public=replace(records[0].public, exponent=5)),
            *records[1:],
        ),
    ):
        with pytest.raises(ValueError):
            broadcast.recover_broadcast(malformed)
    # Canonical CRT value 9 is not an exact cube; floor-root rounding is refused.
    non_cube = tuple(
        broadcast.Broadcast(textbook.RsaPublicKey(n), 9 % n) for n in (5, 7, 11)
    )
    with pytest.raises(ValueError):
        broadcast.recover_broadcast(non_cube)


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


@pytest.mark.parametrize("episode", [None, *(f"5.{n}" for n in range(33, 41))])
def test_set5_cli_output_matches_python(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, "--set", "5", *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    expected = subprocess.run(
        [sys.executable, "-m", "Python.Set5", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )
    assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
        b"\r\n", b"\n"
    )


def test_set5_full_public_transcripts_match_csharp(csharp_cli, tmp_path):
    def exchange_report(result):
        return {
            "request_iv": result.request.iv.hex(),
            "request_ciphertext": result.request.ciphertext.hex(),
            "reply_iv": result.reply.iv.hex(),
            "reply_ciphertext": result.reply.ciphertext.hex(),
            "bob_received": result.bob_received.hex(),
            "echoed": result.echoed.hex(),
            "intercepted": [data.hex() for data in result.intercepted],
        }

    small, large = dh.solve()
    authentication = srp.solve()
    registration = srp.register(
        srp.IDENTITY, srp.PASSWORD, salt=FixtureEntropy(b"SRP salt").bytes(16)
    )
    client = srp.SrpClient(srp.IDENTITY, srp.PASSWORD, private=271)
    session = srp.fixture_server().begin(client.hello)
    attacker = dictionary.DictionaryServer()
    capture = attacker.capture(
        dictionary.SimpleSrpClient(srp.IDENTITY, srp.PASSWORD, private=271)
    )
    key = textbook.fixture_key()
    generated = textbook.RsaPrivateKey.generate(
        bits=96, entropy=FixtureEntropy(b"RSA generation")
    )
    u = srp.scrambling(client.hello.public, session.challenge.public)
    expected = {
        "challenge33": {"small": str(small), "large_hex": f"{large:x}"},
        "challenge34": exchange_report(relay.solve()),
        "challenge35": [exchange_report(result) for result in generator.solve()],
        "challenge36": {
            "accepted": authentication.accepted,
            "wrong_rejected": authentication.wrong_password_rejected,
            "proof_hex": authentication.proof.hex(),
            "salt_hex": registration.salt.hex(),
            "verifier_hex": f"{registration.verifier:x}",
            "a_hex": f"{client.hello.public:x}",
            "b_hex": f"{session.challenge.public:x}",
            "u_hex": f"{u:x}",
        },
        "challenge37": {"accepted": list(zero.solve())},
        "challenge38": {
            "proof_hex": capture.proof.hex(),
            "a_hex": f"{capture.hello.public:x}",
            "b_hex": f"{capture.challenge.public:x}",
            "salt_hex": capture.challenge.salt.hex(),
            "u_hex": f"{capture.challenge.scrambling:x}",
            "candidates": list(attacker.recover(capture, dictionary.WORDS)),
        },
        "challenge39": {
            "n_hex": f"{key.public.modulus:x}",
            "ciphertext_hex": f"{key.public.encrypt_bytes(textbook.MESSAGE).value:x}",
            "plaintext_hex": textbook.solve()[1].hex(),
            "generated_n_hex": f"{generated.public.modulus:x}",
            "generated_ciphertext_hex": f"{generated.public.encrypt_int(42):x}",
        },
        "challenge40": {
            "records": [
                {
                    "n_hex": f"{record.public.modulus:x}",
                    "c_hex": f"{record.ciphertext:x}",
                }
                for record in broadcast.fixture_broadcast()
            ],
            "plaintext_hex": broadcast.solve().hex(),
        },
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "5", "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected


def test_set5_csharp_full_self_checks(csharp_cli):
    subprocess.run(
        [*csharp_cli, "--set", "5", "--test"], capture_output=True, check=True
    )
