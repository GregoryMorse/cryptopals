"""Set 4: independent hash vectors, callback attacks, timing and language parity."""

import importlib
import json
import subprocess
import sys
import threading
from hashlib import sha1, sha256
from hmac import digest as hmac_digest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

from Python.data import DATA
from Python.entropy import FixtureEntropy, WideEntropy192
from Python.Set1.Solution1_7 import EXPECTED_RAW_SHA256
from Python.Set2.Solution2_15 import pkcs7_unpad
from Python.Set2.Solution2_16 import ADMIN, PREFIX
from Python.Set3.Solution3_18 import aes128_ctr
from Python.Set4.extension import forge_extension, forge_extension_manual
from Python.Set4.hashes import (
    LIMIT,
    MD4,
    SHA1,
    glue_padding,
    glue_padding_manual,
    md4_digest_manual,
    sha1_digest_manual,
)
from Python.Set4.Solution4_25 import (
    CtrEditService,
    original_plaintext,
    original_plaintext_manual,
    recover_plaintext,
    recover_plaintext_manual,
)
from Python.Set4.Solution4_26 import CtrCommentService, forge_admin, forge_admin_manual
from Python.Set4.Solution4_27 import (
    IvEqualsKeyService,
    PlaintextLeakError,
    recover_key,
    recover_key_manual,
)
from Python.Set4.Solution4_28 import MESSAGE, SecretPrefixMacService
from Python.Set4.Solution4_29 import SUFFIX
from Python.Set4.timing import (
    FixtureNoise,
    HmacTimingService,
    TimingMeasurement,
    VirtualTimingTransport,
    hmac_sha1,
    hmac_sha1_manual,
    insecure_compare,
    median_manual,
    recover_signature,
    recover_signature_manual,
    recover_signature_noisy_manual,
)
from Python.Set4.timing_http import HttpTimingTransport, make_server


@pytest.mark.parametrize("number", range(25, 33))
def test_every_official_challenge(number):
    module = importlib.import_module(f"Python.Set4.Solution4_{number}")
    assert getattr(module, f"challenge{number}")()


def test_official_data_and_manifest():
    item = json.loads((DATA / "set4-manifest.json").read_text(encoding="utf-8"))[
        "files"
    ][0]
    normalized = (DATA / "25.txt").read_bytes().replace(b"\r\n", b"\n")
    assert sha256(normalized).hexdigest() == item["sha256"]
    assert len(normalized) == item["bytes"]
    assert original_plaintext_manual() == original_plaintext()
    assert sha256(original_plaintext()).hexdigest() == EXPECTED_RAW_SHA256
    assert pkcs7_unpad(original_plaintext()).startswith(b"I'm back")


@pytest.mark.parametrize("size", [1, 15, 16, 17, 257, 1024])
def test_ctr_edit_attack_handles_binary_data_and_bounded_callbacks(size):
    key, nonce = bytes(range(16)), 2**64 - 1
    plaintext = bytes(range(256)) + b"\0"
    service = CtrEditService(key=key, nonce=nonce)
    captured = service.encrypt(plaintext)
    snapshot = bytes(captured)
    calls = []

    def edit(ciphertext, offset, replacement):
        assert len(replacement) <= size
        calls.append((offset, len(replacement)))
        return service.edit(ciphertext, offset, replacement)

    assert recover_plaintext(captured, edit, chunk_size=size) == plaintext
    manual_cipher = service.encrypt_manual(plaintext)
    assert manual_cipher == captured
    assert recover_plaintext_manual(
        manual_cipher, service.edit_manual, chunk_size=size
    ) == plaintext
    assert len(calls) == (len(plaintext) + size - 1) // size
    assert captured == snapshot
    for offset in range(258):
        replacement = b"\xff" * min(17, len(captured) - offset)
        result = service.edit(captured, offset, replacement)
        if offset in (0, 1, 15, 16, 17, 255, 256, 257):
            assert service.edit_manual(captured, offset, replacement) == result
        assert aes128_ctr(result, key, nonce) == (
            plaintext[:offset] + replacement + plaintext[offset + len(replacement) :]
        )


def test_ctr_edit_contract_and_empty_input():
    service = CtrEditService(key=bytes(16))
    assert recover_plaintext(b"", service.edit) == b""
    assert service.edit(b"abc", 3, b"") == b"abc"
    for offset, replacement in [(-1, b""), (4, b""), (3, b"x"), (0, b"abcd")]:
        with pytest.raises(ValueError):
            service.edit(b"abc", offset, replacement)
    with pytest.raises(ValueError):
        recover_plaintext(b"abc", lambda *_: b"")
    with pytest.raises(ValueError):
        recover_plaintext(b"", service.edit, chunk_size=0)


def test_ctr_forgery_changes_only_chosen_bytes_and_uses_one_encryption():
    for seed in range(16):
        service = CtrCommentService(
            key=FixtureEntropy(bytes([seed])).bytes(16), nonce=seed
        )
        observed = []

        def encrypt(data, service=service, observed=observed):
            observed.append(service.encrypt(data))
            return observed[-1]

        forged = forge_admin(encrypt)
        assert len(observed) == 1
        assert forged[: len(PREFIX)] == observed[0][: len(PREFIX)]
        assert (
            forged[len(PREFIX) + len(ADMIN) :]
            == observed[0][len(PREFIX) + len(ADMIN) :]
        )
        assert service.is_admin(forged)
        assert service.is_admin_manual(forged)
        assert not service.is_admin(service.encrypt(ADMIN))
        assert not service.is_admin_manual(service.encrypt_manual(ADMIN))
        assert service.encrypt_manual(ADMIN) == service.encrypt(ADMIN)
        assert service.encrypt_manual(b"A" * len(ADMIN)) == observed[0]
        assert forge_admin_manual(service.encrypt_manual) == forged
        with pytest.raises(ValueError):
            forge_admin_manual(lambda _: b"short")


@pytest.mark.parametrize(
    "key", [bytes(16), bytes([255]) * 16, bytes(range(16)), b"A" * 16]
)
def test_iv_equals_key_attack_uses_receiver_error_and_preserves_padding(key):
    service = IvEqualsKeyService(key=key)
    calls = []

    def validate(ciphertext):
        calls.append(ciphertext)
        return service.validate(ciphertext)

    assert recover_key(service.encrypt, validate) == key
    assert recover_key_manual(service.encrypt_manual, service.validate_manual) == key
    for plaintext in (b"", b"ordinary ASCII", b"A" * 64):
        assert service.encrypt_manual(plaintext) == service.encrypt(plaintext)
    assert service.validate_manual(service.encrypt_manual(b"ordinary ASCII"))
    assert 1 <= len(calls) <= 2
    assert all(len(query) == 80 for query in calls)
    assert service.validate(service.encrypt(b"ordinary ASCII"))
    attempts = 0

    def retry(ciphertext):
        nonlocal attempts
        attempts += 1
        return True if attempts == 1 else service.validate(ciphertext)

    assert recover_key(service.encrypt, retry) == key
    assert attempts == 2
    with pytest.raises(ValueError):
        recover_key(service.encrypt, lambda _: True)
    with pytest.raises(ValueError):
        service.encrypt(b"\x80")
    with pytest.raises(ValueError):
        service.encrypt_manual(b"\x80")
    with pytest.raises(ValueError) as invalid:
        service.validate(b"x")
    assert not isinstance(invalid.value, PlaintextLeakError)


@pytest.mark.parametrize("spec,field", [(SHA1, "sha1"), (MD4, "md4")])
def test_independent_hash_boundary_vectors_incremental_and_nonmutating_digest(
    spec, field
):
    vectors = json.loads((DATA / "hash-reference.json").read_text(encoding="utf-8"))[
        "vectors"
    ]
    for vector in vectors:
        data = bytes.fromhex(vector["input_hex"])
        expected = bytes.fromhex(vector[field])
        assert len(data) == vector["length"]
        assert spec.digest(data) == expected
        if spec is MD4:
            assert md4_digest_manual(data) == expected
        for cut in (0, 1, 55, 56, 63, 64, len(data)):
            context = spec.new().update(data[:cut])
            partial = context.digest()
            assert context.digest() == partial
            assert context.copy().update(data[cut:]).digest() == expected
            assert context.digest() == partial
        bytewise = spec.new()
        for byte in data:
            bytewise.update(bytes([byte]))
        assert bytewise.digest() == expected


@pytest.mark.parametrize(
    "message,expected",
    [
        (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
        (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
        (b"message digest", "d9130a8164549fe818874806e1c7014b"),
        (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "043f8582f241db351ce627e153e7f0e4",
        ),
        (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
    ],
)
def test_rfc1320_md4_vectors(message, expected):
    assert MD4.digest(message).hex() == expected
    assert md4_digest_manual(message).hex() == expected


def test_sha1_standard_vectors_and_million_a():
    for message in (
        b"",
        b"abc",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        b"a" * 1_000_000,
    ):
        assert (
            SHA1.digest(message)
            == sha1_digest_manual(message)
            == sha1(message).digest()
        )


def test_manual_sha1_prefix_mac_and_tamper_detection():
    from Python.Set4.Solution4_28 import SecretPrefixMacService

    for key in (b"", b"K", bytes(range(32))):
        service = SecretPrefixMacService(key=key)
        for message in (b"", b"abc", bytes(range(256))):
            tag = service.sign_manual(message)
            assert tag == service.sign(message)
            assert service.verify_manual(message, tag)
            assert not service.verify_manual(message + b"!", tag)
            assert not service.verify_manual(message, tag[:-1])


def test_padding_every_residue_endianness_and_length_limits():
    for length in range(256):
        for order in ("big", "little"):
            padding = glue_padding(length, order)
            assert glue_padding_manual(length, order) == padding
            assert 9 <= len(padding) <= 72
            assert (length + len(padding)) % 64 == 0
            assert padding[0] == 128 and set(padding[1:-8]) <= {0}
            assert int.from_bytes(padding[-8:], order) == length * 8
    assert len(glue_padding(55, "big")) == 9
    assert len(glue_padding(56, "big")) == 72
    assert len(glue_padding(LIMIT - 1, "big")) == 65
    for invalid in (-1, LIMIT):
        with pytest.raises(ValueError):
            glue_padding(invalid, "big")
    for spec in (SHA1, MD4):
        for processed in (-1, 1, 63, LIMIT):
            with pytest.raises(ValueError):
                spec.new(processed=processed)
        with pytest.raises(ValueError):
            spec.new(state=(0,))
        with pytest.raises(ValueError):
            spec.new(state=tuple([-1] * len(spec.initial)))
        with pytest.raises(ValueError):
            spec.resume(b"x", b"bad", 64)
        context = spec.new(processed=LIMIT - 64)
        with pytest.raises(ValueError):
            context.update(bytes(64))


@pytest.mark.parametrize("spec", [SHA1, MD4])
@pytest.mark.parametrize("key_length", [0, 1, 16, 55, 56, 64, 128])
def test_length_extension_guesses_hidden_prefix_at_all_padding_boundaries(
    spec, key_length
):
    service = SecretPrefixMacService(spec, key=bytes(range(key_length)))
    for length in (0, 1, 55, 56, 63, 64, 119, 120):
        message = bytes(i % 256 for i in range(length))
        tag = service.sign(message)
        queried = []

        def verify(candidate, signature, queried=queried):
            queried.append(candidate)
            return service.verify(candidate, signature)

        forged = forge_extension(spec, message, tag, SUFFIX, verify)
        assert forged.guessed_key_length == key_length
        assert len(queried) == key_length + 1
        assert (
            forged.message
            == message + glue_padding(key_length + length, spec.byteorder) + SUFFIX
        )
        assert service.verify(forged.message, forged.signature)
        assert not service.verify(forged.message + b"!", forged.signature)
        manual = forge_extension_manual(
            spec,
            message,
            service.sign_manual(message),
            SUFFIX,
            service.verify_manual,
        )
        assert manual == forged


def test_extension_rejects_missing_guess_and_hmac_negative_control():
    service = SecretPrefixMacService(key=b"hidden")
    with pytest.raises(ValueError):
        forge_extension(
            SHA1,
            MESSAGE,
            service.sign(MESSAGE),
            SUFFIX,
            service.verify,
            key_lengths=[0],
        )
    key = b"HMAC key"
    with pytest.raises(ValueError):
        forge_extension(
            SHA1,
            MESSAGE,
            hmac_sha1(key, MESSAGE),
            SUFFIX,
            lambda message, tag: hmac_sha1(key, message) == tag,
        )


@pytest.mark.parametrize(
    "key,message,expected",
    [
        (b"\x0b" * 20, b"Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (b"\xaa" * 20, b"\xdd" * 50, "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
        (bytes(range(1, 26)), b"\xcd" * 50, "4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
        (b"\x0c" * 20, b"Test With Truncation", "4c1a03424b55e07fe7f27be1"),
        (
            b"\xaa" * 80,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        ),
        (
            b"\xaa" * 80,
            b"Test Using Larger Than Block-Size Key "
            b"and Larger Than One Block-Size Data",
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
        ),
    ],
)
def test_rfc2202_hmac_vectors(key, message, expected):
    actual = hmac_sha1(key, message)
    assert actual.hex().startswith(expected)
    assert actual == hmac_sha1_manual(key, message)
    assert actual == hmac_digest(key, message, "sha1")


def test_timing_comparison_has_exact_prefix_delay_and_strict_lengths():
    key = b"secret"
    tag = hmac_sha1(key, b"foo")
    service = HmacTimingService(key=key, delay_us=5000)
    transport = VirtualTimingTransport(service)
    for prefix in range(21):
        candidate = bytearray(tag)
        if prefix < 20:
            candidate[prefix] ^= 1
        measurement = transport(bytes(candidate))
        assert measurement == TimingMeasurement(prefix == 20, 10_000 + prefix * 5000)
    assert transport(b"") == TimingMeasurement(False, 10_000)
    waits = []
    assert not insecure_compare(tag, b"x", 5000, waits.append)
    assert not waits
    before = transport.queries
    assert recover_signature(transport) == tag
    assert transport.queries - before <= 20 * 256 + 1
    manual_transport = VirtualTimingTransport(service, manual=True)
    assert recover_signature_manual(manual_transport) == tag
    assert manual_transport.queries <= 20 * 256 + 1
    assert service.secure_verify_manual("foo", tag)
    with pytest.raises(ValueError):
        recover_signature(lambda _: TimingMeasurement(False, 0))


def test_timing_lab_fixed_hmac_certificate():
    from Python.Set4.Solution4_31 import KEY
    from Python.Set4.Solution4_32 import solve, solve_manual

    expected = bytes.fromhex("c3ee4d7eac8da094501071497c739e1be0ea192e")
    assert hmac_sha1(KEY, b"foo") == hmac_sha1_manual(KEY, b"foo") == expected
    assert solve() == solve_manual() == expected


def test_wide_entropy_192_acceptance_and_rejection_boundaries():
    class Blocks:
        def __init__(self, words: list[int]):
            self.words = iter(words)
            self.calls = 0

        def bytes(self, count: int) -> bytes:
            assert count == 24
            self.calls += 1
            return next(self.words).to_bytes(count, "big")

        def below(self, bound: int) -> int:
            raise AssertionError("The wide sampler must consume bytes")

    for manual in (False, True):
        for bound in (1, 2, 19, 8001, 2**31 - 1):
            limit = 2**192 - 2**192 % bound
            accepted = (0, 1, 2**64 + 17, 2**128 + 2**64 + 99, limit - 1)
            source = Blocks(list(accepted) + ([limit] if limit < 2**192 else []))
            sampler = WideEntropy192(source, manual=manual)
            for word in accepted:
                assert sampler.below(bound) == word % bound
            if limit < 2**192:
                with pytest.raises(RuntimeError):
                    sampler.below(bound)
                assert source.calls == len(accepted) + 1
            else:
                assert source.calls == len(accepted)
            with pytest.raises(ValueError):
                sampler.below(0)


@pytest.mark.parametrize("manual", [False, True])
@pytest.mark.parametrize(
    ("cutoff", "samples", "accepted"),
    [(1, 1025, True), (2, 1025, True), (512, 1025, False),
     (10_241, 1, False)],
)
def test_statistical_source_draws_follow_fixed_prefix(manual, cutoff, samples, accepted):
    class ZeroBytes:
        def bytes(self, count: int) -> bytes:
            assert count == 24
            return bytes(count)

        def below(self, bound: int) -> int:
            raise AssertionError("The wide sampler must read bytes")

    class TraceEntropy:
        def __init__(self):
            self.bounds: list[int] = []
            self.sampler = WideEntropy192(ZeroBytes(), manual=manual)

        def bytes(self, count: int) -> bytes:
            return self.sampler.bytes(count)

        def below(self, bound: int) -> int:
            self.bounds.append(bound)
            return self.sampler.below(bound)

    class EndTrace(Exception):
        pass

    attacker = TraceEntropy()
    noise_source = TraceEntropy()
    noise = FixtureNoise(b"unused", entropy=noise_source)
    queries = 0

    def measure(_candidate: bytes) -> TimingMeasurement:
        nonlocal queries
        queries += 1
        elapsed = noise()
        if queries == cutoff and not accepted:
            raise EndTrace
        return TimingMeasurement(queries == cutoff and accepted, elapsed)

    recover = recover_signature_noisy_manual if manual else recover_signature
    kwargs = {"samples": samples, "entropy": attacker, "attempts": 1}
    if not manual:
        kwargs["paired"] = True
    if accepted:
        assert len(recover(measure, **kwargs)) == 20
    else:
        with pytest.raises(EndTrace):
            recover(measure, **kwargs)
    expected_rounds = 20 if cutoff == 10_241 else 1
    assert queries == cutoff
    assert attacker.bounds == list(range(256, 1, -1)) * expected_rounds
    assert noise_source.bounds == [8001, 19] * cutoff


@pytest.mark.parametrize("manual", [False, True])
@pytest.mark.parametrize(
    ("fault", "reject_at", "expected_queries", "expected_noise_bounds"),
    [("shuffle", 2, 0, []), ("jitter", 1, 1, [8001]),
     ("outlier", 2, 1, [8001, 19])],
)
def test_statistical_source_rejection_stops_at_consumed_prefix(
    manual, fault, reject_at, expected_queries, expected_noise_bounds
):
    class RejectNthWord:
        def __init__(self, index: int):
            self.index = index
            self.calls = 0

        def bytes(self, count: int) -> bytes:
            assert count == 24
            self.calls += 1
            return b"\xff" * count if self.calls == self.index else bytes(count)

        def below(self, bound: int) -> int:
            raise AssertionError("The wide sampler must read bytes")

    class TraceEntropy:
        def __init__(self, source: RejectNthWord):
            self.bounds: list[int] = []
            self.wide = WideEntropy192(source, manual=manual)

        def bytes(self, count: int) -> bytes:
            return self.wide.bytes(count)

        def below(self, bound: int) -> int:
            self.bounds.append(bound)
            return self.wide.below(bound)

    attacker_raw = RejectNthWord(reject_at if fault == "shuffle" else -1)
    noise_raw = RejectNthWord(reject_at if fault != "shuffle" else -1)
    attacker = TraceEntropy(attacker_raw)
    noise_source = TraceEntropy(noise_raw)
    noise = FixtureNoise(b"unused", entropy=noise_source)
    queries = 0

    def measure(_candidate: bytes) -> TimingMeasurement:
        nonlocal queries
        queries += 1
        return TimingMeasurement(False, noise())

    recover = recover_signature_noisy_manual if manual else recover_signature
    kwargs = {"samples": 1025, "entropy": attacker, "attempts": 1}
    if not manual:
        kwargs["paired"] = True
    with pytest.raises(RuntimeError, match="Wide uniform sampling exhausted"):
        recover(measure, **kwargs)
    assert queries == expected_queries
    assert attacker.bounds == (
        [256, 255] if fault == "shuffle" else list(range(256, 1, -1))
    )
    assert noise_source.bounds == expected_noise_bounds
    assert attacker_raw.calls == len(attacker.bounds)
    assert noise_raw.calls == len(noise_source.bounds)


@pytest.mark.parametrize("seed", [b"Timing noise", b"Second noise", b"Third noise"])
def test_paired_medians_recover_with_jitter_outliers_and_drift(seed):
    service = HmacTimingService(key=b"another unknown fixture", delay_us=5000)
    transport = VirtualTimingTransport(service, noise=FixtureNoise(seed))
    result = recover_signature(transport, samples=65, paired=True, attempts=2)
    assert service.secure_verify("foo", result)
    assert 20 < transport.queries <= 2_662_402
    manual_transport = VirtualTimingTransport(
        service, noise=FixtureNoise(seed), manual=True
    )
    assert recover_signature_noisy_manual(manual_transport) == result
    assert manual_transport.queries <= 2_662_402
    assert 20 < manual_transport.queries < 2_000_000


def test_manual_median_matches_order_statistic():
    for values in ([0], [2, 1, 3], [9, 9, 1, 5, 8], [4] * 65):
        assert median_manual(list(values)) == sorted(values)[len(values) // 2]
    with pytest.raises(ValueError):
        median_manual([])


def test_paired_source_loops_match_exact_prefix_model():
    class IdentityOrderEntropy:
        def bytes(self, count: int) -> bytes:
            return bytes(count)

        def below(self, bound: int) -> int:
            return bound - 1

    expected = bytes(range(20))

    def measure(candidate: bytes) -> TimingMeasurement:
        prefix = 0
        while prefix < 20 and candidate[prefix] == expected[prefix]:
            prefix += 1
        return TimingMeasurement(candidate == expected, 10_000 + 5000 * prefix)

    source = IdentityOrderEntropy()
    assert recover_signature(
        measure, samples=3, paired=True, entropy=source, attempts=1
    ) == expected
    assert recover_signature_noisy_manual(
        measure, samples=3, entropy=source, attempts=1
    ) == expected

    for recover in (recover_signature, recover_signature_noisy_manual):
        calls = 0

        def accept_first(candidate: bytes) -> TimingMeasurement:
            nonlocal calls
            calls += 1
            return TimingMeasurement(candidate == bytes(20), 0)

        kwargs = {"samples": 1, "entropy": source, "attempts": 1}
        if recover is recover_signature:
            kwargs["paired"] = True
        assert recover(accept_first, **kwargs) == bytes(20)
        assert calls == 1

        calls = 0
        last_candidate = None

        def reject_all(candidate: bytes) -> TimingMeasurement:
            nonlocal calls, last_candidate
            calls += 1
            last_candidate = candidate
            return TimingMeasurement(False, 0)

        with pytest.raises(ValueError):
            recover(reject_all, **kwargs)
        assert calls == 20 * 256 * 2 + 1
        assert last_candidate == bytes(20)


@pytest.mark.parametrize("choice", ["first", "last", "middle"])
@pytest.mark.parametrize("manual", [False, True])
def test_paired_round_visits_every_candidate_once(choice, manual):
    class PatternEntropy:
        def bytes(self, count: int) -> bytes:
            raise AssertionError("The shuffle must use bounded draws")

        def below(self, bound: int) -> int:
            return {"first": 0, "last": bound - 1, "middle": (bound - 1) // 2}[
                choice
            ]

    class EndRound(Exception):
        pass

    calls: list[bytes] = []

    def measure(candidate: bytes) -> TimingMeasurement:
        if len(calls) == 512:
            raise EndRound
        calls.append(candidate)
        return TimingMeasurement(False, 0)

    recover = recover_signature_noisy_manual if manual else recover_signature
    kwargs = {"samples": 1, "entropy": PatternEntropy(), "attempts": 1}
    if not manual:
        kwargs["paired"] = True
    with pytest.raises(EndRound):
        recover(measure, **kwargs)
    first = [calls[2 * index][0] for index in range(256)]
    assert sorted(first) == list(range(256))
    assert all(calls[2 * index + 1][0] == first[index] ^ 128 for index in range(256))
    assert all(
        len(candidate) == 20 and candidate[1:] == bytes(19) for candidate in calls
    )


def test_single_sample_fails_in_the_noisy_5ms_fixture():
    service = HmacTimingService(key=b"another unknown fixture", delay_us=5000)
    transport = VirtualTimingTransport(service, noise=FixtureNoise(b"Timing noise"))
    with pytest.raises(ValueError):
        recover_signature(transport)


def test_http_endpoint_statuses_measured_transport_and_localhost_boundary():
    key = b"HTTP fixture"
    service = HmacTimingService(key=key, delay_us=0)
    server = make_server(0, service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        transport = HttpTimingTransport(origin, "fichier/é.txt")
        correct = hmac_sha1(key, "fichier/é.txt".encode())
        assert transport(correct).accepted
        assert not transport(bytes(20)).accepted
        assert transport.queries == 2
        for path, status in [
            ("/missing", 404),
            ("/test", 400),
            ("/test?file=a&signature=bad", 400),
            ("/test?file=a&file=b&signature=" + correct.hex(), 400),
        ]:
            with pytest.raises(HTTPError) as error:
                urlopen(origin + path, timeout=5)
            assert error.value.code == status
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    with pytest.raises(ValueError):
        HttpTimingTransport("https://example.com")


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


@pytest.mark.parametrize("episode", [None, *(f"4.{n}" for n in range(25, 33))])
def test_set4_cli_output_matches_python(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, "--set", "4", *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    expected = subprocess.run(
        [sys.executable, "-m", "Python.Set4", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )
    assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
        b"\r\n", b"\n"
    )


def test_set4_full_report_matches_python(csharp_cli, tmp_path):
    modules = {
        n: importlib.import_module(f"Python.Set4.Solution4_{n}") for n in range(25, 33)
    }
    service = CtrEditService(key=bytes(range(16)))
    captured = service.encrypt(original_plaintext())
    comments = CtrCommentService(key=bytes(range(16)))
    forged = forge_admin(comments.encrypt)
    sha1_forgery, md4_forgery = modules[29].solve(), modules[30].solve()
    expected = {
        "challenge25": {
            "ciphertext_hex": captured.hex(),
            "plaintext_sha256": sha256(
                recover_plaintext(captured, service.edit)
            ).hexdigest(),
        },
        "challenge26": {
            "direct_admin": comments.is_admin(comments.encrypt(ADMIN)),
            "forged_admin": comments.is_admin(forged),
            "ciphertext_hex": forged.hex(),
        },
        "challenge27": {"key_hex": modules[27].solve().hex()},
        "challenge28": {"signature_hex": modules[28].solve().hex()},
        "challenge29": {
            "message_hex": sha1_forgery.message.hex(),
            "signature_hex": sha1_forgery.signature.hex(),
            "key_length": sha1_forgery.guessed_key_length,
        },
        "challenge30": {
            "message_hex": md4_forgery.message.hex(),
            "signature_hex": md4_forgery.signature.hex(),
            "key_length": md4_forgery.guessed_key_length,
        },
        "challenge31": {"signature_hex": modules[31].solve().hex()},
        "challenge32": {"signature_hex": modules[32].solve().hex()},
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "4", "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected
