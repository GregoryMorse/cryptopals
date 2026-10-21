"""Set 3: independent MT vectors, oracle-only attacks, byte boundaries and parity."""

import importlib
import json
import random
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from Python.data import DATA, read_base64_lines
from Python.entropy import FixtureEntropy
from Python.Set1.Solution1_7 import aes128_ecb_encrypt
from Python.Set3.Solution3_17 import (
    MESSAGES,
    MESSAGES_MANUAL,
    PaddingOracleAttacker,
    PaddingOracleService,
    SealedMessage,
)
from Python.Set3.Solution3_18 import (
    CAPACITY,
    aes128_ctr,
    aes128_ctr_manual,
    little_endian64_manual,
)
from Python.Set3.Solution3_19 import (
    DEFAULT_CRIBS,
    FixedNonceCtrService,
    SubstitutionAttacker,
)
from Python.Set3.Solution3_19 import solve_manual as solve19_manual
from Python.Set3.Solution3_20 import recover_common, recover_common_manual
from Python.Set3.Solution3_21 import MASK, MT19937, N, temper
from Python.Set3.Solution3_22 import SimulatedClock, TimestampOracle, recent_seeds
from Python.Set3.Solution3_23 import (
    clone,
    clone_manual,
    undo_left,
    undo_right,
    untemper,
)
from Python.Set3.Solution3_24 import (
    KNOWN_SUFFIX,
    MTStreamService,
    ResetTokenService,
    mt_stream,
    mt_stream_manual,
    recover_seed,
    recover_seeds_manual,
    reset_token,
    reset_token_manual,
    token_seeds,
    token_seeds_manual,
)


@pytest.mark.parametrize("number", range(17, 25))
def test_every_official_example(number):
    module = importlib.import_module(f"Python.Set3.Solution3_{number}")
    assert getattr(module, f"challenge{number}")()


@pytest.mark.parametrize(
    "plaintext",
    [
        *MESSAGES,
        b"",
        b"\xff",
        bytes(range(256)),
        *(bytes([16 - length % 16]) * length for length in range(32)),
    ],
)
def test_padding_oracle_recovers_all_padding_lengths_and_arbitrary_bytes(plaintext):
    service = PaddingOracleService(
        (plaintext,), key=bytes(range(16)), entropy=FixtureEntropy(b"Padding check")
    )
    packet = service.issue()
    snapshot = packet.ciphertext
    calls = 0

    def valid(ciphertext, iv):
        nonlocal calls
        calls += 1
        return service.valid(ciphertext, iv)

    assert PaddingOracleAttacker(valid).recover(packet) == plaintext
    assert packet.ciphertext == snapshot
    assert calls <= (4096 + 256) * (len(packet.ciphertext) // 16)
    assert not service.valid(b"", packet.iv)
    assert not service.valid(b"x", packet.iv)
    assert not service.valid(packet.ciphertext, bytes(15))


def test_padding_oracle_confirms_01_instead_of_accepting_an_accidental_02():
    # With IV zero, the first trial also exposes the original 02 02 padding.
    service = PaddingOracleService(
        (b"A" * 14,), key=bytes(16), entropy=FixtureEntropy(b"Confirmation")
    )
    issued = service.issue()
    target = aes128_ecb_encrypt(b"A" * 14 + b"\x02\x02", bytes(16))
    packet = SealedMessage(bytes(16), target)
    positives = []

    def valid(ciphertext, iv):
        accepted = service.valid(ciphertext, iv)
        if accepted:
            positives.append(iv)
        return accepted

    assert PaddingOracleAttacker(valid).recover(packet) == b"A" * 14
    assert bytes(16) in positives  # The longer padding really was encountered.
    assert not service.valid(target, bytes(14) + b"\x01\x00")
    assert issued.iv != bytes(16)


@pytest.mark.parametrize(
    "plaintext", [b"", b"A" * 14, b"A" * 15, b"A" * 16, b"\xff" * 31]
)
def test_manual_padding_oracle_matches_library_and_recovers(plaintext):
    assert MESSAGES_MANUAL == MESSAGES
    key, seed = bytes(range(16)), b"manual padding parity"
    reference = PaddingOracleService(
        (plaintext,), key=key, entropy=FixtureEntropy(seed)
    )
    manual = PaddingOracleService((plaintext,), key=key, entropy=FixtureEntropy(seed))
    packet = reference.issue()
    assert packet == manual.issue_manual()
    for iv in (packet.iv, bytes(16), bytes(range(16))):
        assert manual.valid_manual(packet.ciphertext, iv) == reference.valid(
            packet.ciphertext, iv
        )
    recovered = PaddingOracleAttacker(manual.valid_manual, manual=True).recover(packet)
    assert recovered == plaintext
    assert recovered == PaddingOracleAttacker(reference.valid).recover(packet)


def test_padding_services_use_fresh_ivs_and_attackers_reject_unusable_oracles():
    service = PaddingOracleService(entropy=FixtureEntropy(b"Fresh IVs"))
    assert service.issue().iv != service.issue().iv
    packet = SealedMessage(bytes(16), bytes(16))
    for oracle in (lambda ciphertext, iv: False, lambda ciphertext, iv: True):
        with pytest.raises(ValueError):
            PaddingOracleAttacker(oracle).recover(packet)
    for packet in (SealedMessage(b"", bytes(16)), SealedMessage(bytes(16), b"")):
        with pytest.raises(ValueError):
            PaddingOracleAttacker(service.valid).recover(packet)


@pytest.mark.parametrize("nonce", [0, 1, 0x0123456789ABCDEF, 2**64 - 1])
def test_ctr_little_endian_counter_and_every_random_access_boundary(nonce):
    key, data = bytes(range(16)), bytes(range(256)) + b"\xff"
    counter_blocks = b"".join(
        nonce.to_bytes(8, "little") + counter.to_bytes(8, "little")
        for counter in range(17)
    )
    stream = aes128_ecb_encrypt(counter_blocks, key)
    expected = bytes(a ^ b for a, b in zip(data, stream[: len(data)], strict=True))
    actual = aes128_ctr(data, key, nonce)
    assert actual == expected
    assert aes128_ctr_manual(data, key, nonce) == expected
    assert little_endian64_manual(nonce) == nonce.to_bytes(8, "little")
    assert aes128_ctr(actual, key, nonce) == data
    assert aes128_ctr_manual(actual, key, nonce) == data
    for cut in range(len(data) + 1):
        assert aes128_ctr(data[cut:], key, nonce, offset=cut) == actual[cut:]
        assert aes128_ctr_manual(data[cut:], key, nonce, offset=cut) == actual[cut:]
        assert (
            aes128_ctr(data[:cut], key, nonce)
            + aes128_ctr(data[cut:], key, nonce, offset=cut)
            == actual
        )


def test_ctr_last_counter_and_wrapping_rejection():
    key = bytes(16)
    assert aes128_ctr(bytes(16), key, 2**64 - 1, offset=CAPACITY - 16) == (
        aes128_ecb_encrypt(b"\xff" * 16, key)
    )
    assert aes128_ctr_manual(bytes(16), key, 2**64 - 1, offset=CAPACITY - 16) == (
        aes128_ecb_encrypt(b"\xff" * 16, key)
    )
    assert aes128_ctr(b"", key, offset=CAPACITY) == b""
    assert aes128_ctr_manual(b"", key, offset=CAPACITY) == b""
    for data, nonce, offset in (
        (b"x", 0, CAPACITY),
        (bytes(17), 0, CAPACITY - 16),
        (b"", 0, CAPACITY + 1),
        (b"", -1, 0),
        (b"", 2**64, 0),
        (b"", 0, -1),
    ):
        with pytest.raises(ValueError):
            aes128_ctr(data, key, nonce, offset=offset)
        with pytest.raises(ValueError):
            aes128_ctr_manual(data, key, nonce, offset=offset)
    with pytest.raises(ValueError):
        aes128_ctr(b"", bytes(15))
    with pytest.raises(ValueError):
        aes128_ctr_manual(b"", bytes(15))
    for word in (-1, 2**64):
        with pytest.raises(ValueError):
            little_endian64_manual(word)


def test_fixed_nonce_reuse_and_explicit_crib_propagation_and_conflict_atomicity():
    messages = (b"A complete chosen sentence.", b"A second intercepted line.")
    ciphertexts = FixedNonceCtrService(key=bytes(16)).encrypt_many(messages)
    width = min(map(len, messages))
    assert bytes(
        a ^ b for a, b in zip(*[row[:width] for row in ciphertexts], strict=True)
    ) == (bytes(a ^ b for a, b in zip(*[row[:width] for row in messages], strict=True)))
    attacker = SubstitutionAttacker(ciphertexts)
    attacker.add_crib(0, 0, messages[0])
    before = attacker.recover()
    assert before.plaintexts == messages
    for line, offset, crib in (
        (0, 0, b"Wrong"),
        (0, -1, b"A"),
        (2, 0, b"A"),
        (0, 0, b""),
    ):
        with pytest.raises(ValueError):
            attacker.add_crib(line, offset, crib)
        assert attacker.recover() == before


def test_challenge19_tail_uncertainty_and_explicit_minimal_crib():
    messages = read_base64_lines(DATA / "19.txt")
    attacker = SubstitutionAttacker(
        FixedNonceCtrService(key=bytes(range(16))).encrypt_many(messages)
    )
    initial = attacker.recover()
    assert tuple(row[:34] for row in initial.plaintexts) == tuple(
        row[:34] for row in messages
    )
    assert initial.plaintexts != messages
    assert initial.columns[34].samples == 2
    assert initial.columns[37].samples == 1
    assert DEFAULT_CRIBS == ((37, 34, b"urn,"),)
    for line, offset, crib in DEFAULT_CRIBS:
        attacker.add_crib(line, offset, crib)
    corrected = attacker.recover()
    assert corrected.plaintexts == messages
    assert corrected.crib_positions == (34, 35, 36, 37)
    service = FixedNonceCtrService(key=bytes(range(16)))
    assert service.encrypt_many_manual(messages) == service.encrypt_many(messages)
    manual = SubstitutionAttacker(service.encrypt_many_manual(messages), manual=True)
    assert manual.recover() == initial
    for line, offset, crib in DEFAULT_CRIBS:
        manual.add_crib(line, offset, crib)
    assert manual.recover() == corrected == solve19_manual()


def test_common_prefix_reduction_uses_every_record_and_reports_no_guessed_tails():
    messages = read_base64_lines(DATA / "20.txt")
    result = recover_common(
        FixedNonceCtrService(key=bytes(range(16))).encrypt_many(messages)
    )
    manual = recover_common_manual(
        FixedNonceCtrService(key=bytes(range(16))).encrypt_many_manual(messages)
    )
    assert manual == result
    assert len(messages) == 60 and len(result.keystream) == 53
    assert result.plaintexts == tuple(row[:53] for row in messages)
    assert all(column.samples == 60 for column in result.columns)
    for ciphertexts in ((), (b"",), (b"x", b"")):
        with pytest.raises(ValueError):
            recover_common(ciphertexts)
        with pytest.raises(ValueError):
            recover_common_manual(ciphertexts)


def test_set3_datasets_match_recorded_official_hashes():
    manifest = json.loads((DATA / "set3-manifest.json").read_text(encoding="utf-8"))
    for item in manifest["files"]:
        content = (
            (DATA / f"{item['challenge']}.txt")
            .read_text(encoding="ascii")
            .encode("ascii")
        )
        assert sha256(content).hexdigest() == item["sha256"]
        assert len(content) == item["bytes"]
        assert len(content.splitlines()) == item["lines"]


@pytest.mark.parametrize("seed", [0, 1, 5489, MASK])
def test_mt_matches_independent_complete_reference_vectors_and_cpython(seed):
    references = json.loads(
        (DATA / "mt19937-reference.json").read_text(encoding="utf-8")
    )
    reference = next(item for item in references["vectors"] if item["seed"] == seed)
    generator = MT19937(seed)
    # CPython uses a different seed API; bridge only the initialized state.
    cpython = random.Random()
    cpython.setstate((3, tuple(generator._state) + (N,), None))
    words = [generator.next_uint32() for _ in range(reference["count"])]
    assert words == [cpython.getrandbits(32) for _ in words]
    assert (
        sha256(b"".join(word.to_bytes(4, "little") for word in words)).hexdigest()
        == (reference["sha256_le32"])
    )
    assert {index: words[int(index)] for index in reference["checkpoints"]} == (
        reference["checkpoints"]
    )


def test_mt_contracts_and_word_byte_order():
    generator = MT19937(5489)
    word = generator.next_uint32()
    assert MT19937(5489).bytes(3) == word.to_bytes(4, "little")[:3]
    for count in range(65):
        reference, manual = MT19937(5489), MT19937(5489)
        assert reference.bytes(count) == manual.bytes_manual(count)
        assert reference.next_uint32() == manual.next_uint32()
    # Partial calls consume their entire last word; this is an explicit API contract.
    generator = MT19937(5489)
    generator.bytes(1)
    expected = MT19937(5489)
    expected.next_uint32()
    assert generator.next_uint32() == expected.next_uint32()
    for seed in (-1, 2**32):
        with pytest.raises(ValueError):
            MT19937(seed)
    with pytest.raises(ValueError):
        MT19937(0).bytes_manual(-1)
    for state in ([0] * 623, [0] * 625, [-1] * 624, [2**32] * 624):
        with pytest.raises(ValueError):
            MT19937.from_state(state)


@pytest.mark.parametrize("skip", [0, 1, 227, 623, 624, 1000])
def test_mt_clone_predicts_actual_future_from_any_capture_phase(skip):
    source = MT19937(0x12345678)
    for _ in range(skip):
        source.next_uint32()
    observed = [source.next_uint32() for _ in range(N)]
    copied, manual = clone(observed), clone_manual(observed)
    expected = [source.next_uint32() for _ in range(10000)]
    assert [copied.next_uint32() for _ in range(10000)] == expected
    assert [manual.next_uint32() for _ in range(10000)] == expected


def test_untemper_all_basis_bits_and_generic_masked_shift_inversion():
    entropy = FixtureEntropy(b"Untemper")
    values = [0, MASK, *(1 << bit for bit in range(32))]
    values += [int.from_bytes(entropy.bytes(4), "little") for _ in range(1000)]
    assert all(untemper(temper(value)) == value for value in values)
    for shift in range(1, 32):
        for value in values[:34]:
            mask = int.from_bytes(entropy.bytes(4), "little")
            assert undo_right(value ^ (value >> shift), shift) == value
            assert undo_left(value ^ ((value << shift) & mask), shift, mask) == value
    for outputs in ([0] * 623, [0] * 625):
        with pytest.raises(ValueError):
            clone(outputs)
        with pytest.raises(ValueError):
            clone_manual(outputs)


def test_timestamp_window_includes_endpoints_and_clips_at_epoch():
    for seed, now, window in (
        (0, 0, 0),
        (0, 17, 17),
        (12345, 12345, 0),
        (MASK, MASK, 0),
    ):
        candidates = recent_seeds(MT19937(seed).next_uint32(), now, window=window)
        assert seed in candidates
        assert all(max(0, now - window) <= candidate <= now for candidate in candidates)
        assert all(
            MT19937(candidate).next_uint32() == MT19937(seed).next_uint32()
            for candidate in candidates
        )
    assert not recent_seeds(MT19937(0).next_uint32(), 1, window=0)
    clock = SimulatedClock(1_700_000_000)
    observed = TimestampOracle(clock, entropy=FixtureEntropy(b"Clock")).issue()
    assert 1_700_000_080 <= clock.now <= 1_700_002_000
    assert recent_seeds(observed, clock.now)
    with pytest.raises(ValueError):
        SimulatedClock(MASK).advance(1)


@pytest.mark.parametrize("seed", [0, 1, 1337, 65535])
def test_mt_stream_binary_round_trip_and_seed_boundary_search(seed):
    data = bytes(range(256)) + KNOWN_SUFFIX
    encrypted = mt_stream(data, seed)
    assert mt_stream_manual(data, seed) == encrypted
    assert mt_stream(encrypted, seed) == data
    assert mt_stream_manual(encrypted, seed) == data
    assert recover_seed(encrypted, first=seed, last=seed) == seed
    assert recover_seeds_manual(encrypted, first=seed, last=seed) == (seed,)
    if seed == 65535:
        assert recover_seed(encrypted) == seed  # Full space includes the final seed.
        assert recover_seeds_manual(encrypted) == (seed,)
    assert recover_seed(encrypted, first=2, last=3) is None


def test_reset_tokens_use_multiple_words_and_full_recent_window():
    timestamp = 1_700_000_000
    issuer = ResetTokenService(lambda: timestamp)
    token = issuer.issue()
    assert token == reset_token(timestamp) == reset_token_manual(timestamp)
    assert len(token) == 16
    assert token_seeds(token, timestamp + 100, window=100) == (timestamp,)
    assert token_seeds_manual(token, timestamp + 100, window=100) == (timestamp,)
    assert token_seeds(token, timestamp + 100, window=99) == ()
    assert token_seeds(bytes(16), timestamp + 100, window=100) == ()
    assert token_seeds(reset_token(0), 0, window=0) == (0,)
    with pytest.raises(ValueError):
        token_seeds(b"x", timestamp)
    with pytest.raises(ValueError):
        recover_seed(b"x", b"")
    with pytest.raises(ValueError):
        mt_stream(b"", 65536)


def test_mt_suffix_collision_is_exposed_as_candidates():
    first_byte = {}
    for seed in range(257):
        byte = MT19937(seed).bytes_manual(1)
        if byte in first_byte:
            earlier = first_byte[byte]
            ciphertext = mt_stream_manual(b"A", seed)
            candidates = recover_seeds_manual(ciphertext, b"A", first=0, last=seed)
            assert earlier in candidates and seed in candidates
            assert recover_seed(ciphertext, b"A", first=0, last=seed) == earlier
            break
        first_byte[byte] = seed
    else:
        pytest.fail("257 seeds must collide on an eight-bit output")


@pytest.fixture(scope="module")
def csharp_cli():
    root = Path(__file__).resolve().parents[1]
    build = subprocess.run(
        ["dotnet", "build", str(root / "CSharp")],
        cwd=root,
        capture_output=True,
    )
    if build.returncode:
        if b"Value cannot be null. (Parameter 'path1')" not in (
            build.stdout + build.stderr
        ):
            build.check_returncode()
        subprocess.run(
            ["dotnet", "build", str(root / "CSharp"), "--no-restore"],
            cwd=root,
            capture_output=True,
            check=True,
        )
    return ["dotnet", str(root / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll")]


@pytest.mark.parametrize("episode", [None, *(f"3.{n}" for n in range(17, 25))])
def test_set3_cli_output_matches_python(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, "--set", "3", *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    expected = subprocess.run(
        [sys.executable, "-m", "Python.Set3", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )
    assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
        b"\r\n", b"\n"
    )


def test_all_set3_results_match_between_csharp_and_python(csharp_cli, tmp_path):
    modules = {
        number: importlib.import_module(f"Python.Set3.Solution3_{number}")
        for number in range(17, 25)
    }
    key = bytes(range(16))
    service = PaddingOracleService(key=key, entropy=FixtureEntropy(b"Packet"))
    packet = service.issue()
    substitution, statistical = modules[19].solve(), modules[20].solve()
    original = MT19937(0x12345678)
    copied = clone(original.next_uint32() for _ in range(N))
    stream_service = MTStreamService(seed=1337, entropy=FixtureEntropy(b"MT stream"))
    ciphertext = stream_service.encrypt(KNOWN_SUFFIX)
    expected = {
        "challenge17": {
            "iv_hex": packet.iv.hex(),
            "ciphertext_hex": packet.ciphertext.hex(),
            "plaintext_hex": PaddingOracleAttacker(service.valid).recover(packet).hex(),
        },
        "challenge18": {"plaintext_hex": modules[18].solve().hex()},
        "challenge19": {
            "keystream_hex": substitution.keystream.hex(),
            "plaintext_hex": [row.hex() for row in substitution.plaintexts],
            "samples": [column.samples for column in substitution.columns],
            "margins": [column.margin for column in substitution.columns],
            "crib_positions": list(substitution.crib_positions),
        },
        "challenge20": {
            "keystream_hex": statistical.keystream.hex(),
            "plaintext_hex": [row.hex() for row in statistical.plaintexts],
            "common_length": len(statistical.keystream),
        },
        "challenge21": {
            "first": list(modules[21].solve()),
            "sha256_10000": sha256(MT19937(5489).bytes(40000)).hexdigest(),
        },
        "challenge22": {"seeds": list(modules[22].solve())},
        "challenge23": {
            "predicted": list(modules[23].solve()),
            "sha256_10000": sha256(copied.bytes(40000)).hexdigest(),
        },
        "challenge24": {
            "ciphertext_hex": ciphertext.hex(),
            "seed": recover_seed(ciphertext),
            "token_hex": reset_token(1_700_000_000).hex(),
            "token_seeds": list(token_seeds(reset_token(1_700_000_000), 1_700_000_137)),
        },
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "3", "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected
