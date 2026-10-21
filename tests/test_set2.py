"""Set 2: official vectors, byte-level attacks and independent language parity."""

import importlib
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from Python.data import DATA, read_base64
from Python.entropy import FixtureEntropy
from Python.Set1.Solution1_7 import EXPECTED_RAW_SHA256, aes128_ecb_encrypt
from Python.Set1.Solution1_8 import repeated_block_pairs
from Python.Set2.Solution2_9 import pkcs7_pad, pkcs7_pad_manual
from Python.Set2.Solution2_10 import (
    IV,
    KEY,
    aes128_cbc_decrypt,
    aes128_cbc_decrypt_manual,
    aes128_cbc_encrypt,
    aes128_cbc_encrypt_manual,
)
from Python.Set2.Solution2_10 import (
    solve_manual as solve_challenge10_manual,
)
from Python.Set2.Solution2_11 import (
    PROBE,
    CipherMode,
    EncryptionOracle,
    classify_mode,
    classify_mode_manual,
    detect_mode,
    detect_mode_manual,
)
from Python.Set2.Solution2_12 import (
    DEFAULT_SECRET,
    DEFAULT_SECRET_MANUAL,
    ByteAtATimeAttacker,
    SuffixOracle,
    discover_block_size,
)
from Python.Set2.Solution2_13 import (
    Profile,
    ProfileService,
    parse_cookie,
    profile_for,
)
from Python.Set2.Solution2_13 import (
    forge_admin as forge_profile,
)
from Python.Set2.Solution2_14 import (
    PrefixedByteAtATimeAttacker,
    PrefixedSuffixOracle,
    discover_prefix,
)
from Python.Set2.Solution2_15 import pkcs7_unpad, pkcs7_unpad_manual
from Python.Set2.Solution2_16 import (
    ADMIN,
    PREFIX,
    CommentService,
    quote_userdata_manual,
)
from Python.Set2.Solution2_16 import forge_admin as forge_comment


@pytest.mark.parametrize("number", range(9, 17))
def test_every_official_challenge(number):
    module = importlib.import_module(f"Python.Set2.Solution2_{number}")
    assert getattr(module, f"challenge{number}")()


def test_padding_round_trips_every_block_size_and_boundary():
    for size in range(1, 256):
        for length in (0, 1, size - 1, size, size + 1, 2 * size):
            data = FixtureEntropy(bytes([size])).bytes(length)
            result = pkcs7_pad(data, size)
            assert pkcs7_pad_manual(data, size) == result
            count = size - length % size
            assert result == data + bytes([count]) * count
            assert len(result) % size == 0
            assert len(result) > len(data)
            assert pkcs7_unpad(result, size) == data
            assert pkcs7_unpad_manual(result, size) == data
    for size in (-1, 0, 256):
        with pytest.raises(ValueError):
            pkcs7_pad(b"", size)
        with pytest.raises(ValueError):
            pkcs7_pad_manual(b"", size)
        with pytest.raises(ValueError):
            pkcs7_unpad(b"\1", size)
        with pytest.raises(ValueError):
            pkcs7_unpad_manual(b"\1", size)


def test_padding_validator_checks_every_suffix_byte():
    for count in range(1, 17):
        padded = pkcs7_pad(bytes(16 - count))
        for position in range(16 - count, 16):
            bad = bytearray(padded)
            bad[position] ^= 1
            with pytest.raises(ValueError):
                pkcs7_unpad(bytes(bad))
            with pytest.raises(ValueError):
                pkcs7_unpad_manual(bytes(bad))
    for bad in (b"", b"x", bytes(16), bytes([17]) * 16):
        with pytest.raises(ValueError):
            pkcs7_unpad(bad)
        with pytest.raises(ValueError):
            pkcs7_unpad_manual(bad)
    for suffix in (b"\1", b"\2\2", b"\x10" * 16):
        assert pkcs7_unpad(pkcs7_pad(b"payload" + suffix)) == b"payload" + suffix
        assert (
            pkcs7_unpad_manual(pkcs7_pad(b"payload" + suffix))
            == b"payload" + suffix
        )


def test_manual_cbc_nist_vectors_raw_blocks_and_full_dataset():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710"
    )
    ciphertext = bytes.fromhex(
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7"
    )
    assert aes128_cbc_encrypt(plaintext, key, iv) == ciphertext
    assert aes128_cbc_decrypt(ciphertext, key, iv) == plaintext
    assert aes128_cbc_encrypt_manual(plaintext, key, iv) == ciphertext
    assert aes128_cbc_decrypt_manual(ciphertext, key, iv) == plaintext
    for blocks in range(33):
        entropy = FixtureEntropy(bytes([blocks]))
        data, random_key, random_iv = (
            entropy.bytes(blocks * 16),
            entropy.bytes(16),
            entropy.bytes(16),
        )
        encrypted = aes128_cbc_encrypt(data, random_key, random_iv)
        assert aes128_cbc_decrypt(encrypted, random_key, random_iv) == data
        assert aes128_cbc_encrypt_manual(data, random_key, random_iv) == encrypted
        assert aes128_cbc_decrypt_manual(encrypted, random_key, random_iv) == data
    assert aes128_cbc_encrypt(b"", key, iv) == aes128_cbc_decrypt(b"", key, iv) == b""
    assert aes128_cbc_encrypt_manual(b"", key, iv) == b""
    assert aes128_cbc_decrypt_manual(b"", key, iv) == b""
    for length, key_size, iv_size in (
        (1, 16, 16),
        (0, 24, 16),
        (0, 16, 15),
        (17, 16, 16),
    ):
        for primitive in (
            aes128_cbc_encrypt,
            aes128_cbc_decrypt,
            aes128_cbc_encrypt_manual,
            aes128_cbc_decrypt_manual,
        ):
            with pytest.raises(ValueError):
                primitive(bytes(length), bytes(key_size), bytes(iv_size))
    raw = aes128_cbc_decrypt(read_base64(DATA / "10.txt"), KEY, IV)
    assert sha256(raw).hexdigest() == EXPECTED_RAW_SHA256
    assert solve_challenge10_manual() == raw
    assert raw[-4:] == b"\x04" * 4
    assert aes128_cbc_encrypt(raw, KEY, IV) == read_base64(DATA / "10.txt")
    assert aes128_cbc_encrypt_manual(raw, KEY, IV) == read_base64(DATA / "10.txt")


def test_official_dataset_manifest():
    manifest = json.loads((DATA / "set2-manifest.json").read_text(encoding="utf-8"))
    item = manifest["files"][0]
    data = (DATA / "10.txt").read_bytes().replace(b"\r\n", b"\n")
    assert sha256(data).hexdigest() == item["sha256"]
    assert len(data) == item["bytes"]
    assert len(data.splitlines()) == item["lines"]


def test_mode_oracle_and_detector_use_only_ciphertext():
    for mode in CipherMode:
        for seed in range(64):
            oracle = EncryptionOracle(
                FixtureEntropy(bytes([seed]), mode=0 if mode is CipherMode.ECB else 1)
            )
            manual = EncryptionOracle(
                FixtureEntropy(bytes([seed]), mode=0 if mode is CipherMode.ECB else 1)
            )
            assert detect_mode(oracle.encrypt) is mode
            assert detect_mode_manual(manual.encrypt_manual) is mode
            reference = EncryptionOracle(
                FixtureEntropy(bytes([seed]), mode=0 if mode is CipherMode.ECB else 1)
            ).encrypt(PROBE)
            manual_cipher = EncryptionOracle(
                FixtureEntropy(bytes([seed]), mode=0 if mode is CipherMode.ECB else 1)
            ).encrypt_manual(PROBE)
            assert manual_cipher == reference
            assert classify_mode_manual(reference) is classify_mode(reference) is mode
    key = bytes(16)
    iv = aes128_ecb_encrypt(bytes(16), key)
    ciphertext = aes128_cbc_encrypt(iv * 3, key, iv)
    assert ciphertext == iv * 3
    assert repeated_block_pairs(ciphertext) == 3
    deceptive = aes128_cbc_encrypt(iv * 8, key, iv)
    assert repeated_block_pairs(deceptive) == 28
    assert classify_mode(deceptive) is CipherMode.CBC
    assert classify_mode_manual(deceptive) is CipherMode.CBC
    for malformed in (b"", bytes(127), bytes(129)):
        with pytest.raises(ValueError):
            classify_mode(malformed)
        with pytest.raises(ValueError):
            classify_mode_manual(malformed)


def test_mode_boundary_invariant_for_every_prefix_length():
    key = bytes(range(16))
    iv = bytes(reversed(range(16)))
    for prefix_length in range(5, 11):
        for prefix_byte in (0, ord("A"), ord("B")):
            plaintext = pkcs7_pad(
                bytes([prefix_byte]) * prefix_length + PROBE + b"tail!"
            )
            ecb = aes128_ecb_encrypt(plaintext, key)
            cbc = aes128_cbc_encrypt(plaintext, key, iv)
            assert classify_mode(ecb) is classify_mode_manual(ecb) is CipherMode.ECB
            assert classify_mode(cbc) is classify_mode_manual(cbc) is CipherMode.CBC


@pytest.mark.parametrize(
    "secret",
    [b"", b"\0", b"\xff", b"\1" * 15, b"\x10" * 16, bytes(range(256)), DEFAULT_SECRET],
)
def test_suffix_attack_recovers_binary_payload_and_exact_length(secret):
    service = SuffixOracle(secret, key=bytes(range(16)))
    calls = []

    def query(data):
        calls.append(len(data))
        return service.encrypt(data)

    assert discover_block_size(query) == 16
    calls.clear()
    assert ByteAtATimeAttacker(query).recover() == secret
    assert len(calls) <= 2 * len(secret) + 100
    assert all(length <= 4096 for length in calls)


def test_suffix_manual_and_reference_oracles_agree_and_recover():
    assert DEFAULT_SECRET_MANUAL == DEFAULT_SECRET
    key = bytes(range(16))
    for secret in (
        b"", b"\0", b"\xff", bytes(range(16)), bytes(range(17)), bytes(range(256))
    ):
        service = SuffixOracle(secret, key=key)
        for data in (b"", b"A" * 15, b"A" * 16, bytes(range(255))):
            assert service.encrypt_manual(data) == service.encrypt(data)
        assert (
            ByteAtATimeAttacker(service.encrypt_manual, manual=True).recover() == secret
        )


@pytest.mark.parametrize("length", range(81))
def test_prefix_discovery_all_alignments_and_repeated_prefix_bytes(length):
    secret = b"\0\xff" + b"\x04" * 4
    service = PrefixedSuffixOracle(secret, key=bytes(16), prefix=b"B" * length)
    alignment = discover_prefix(service.encrypt, 16)
    assert alignment.prefix_length == length
    assert alignment.padding == -length % 16
    assert alignment.skip_blocks == (length + alignment.padding) // 16
    assert PrefixedByteAtATimeAttacker(service.encrypt).recover() == secret
    for data in (b"", b"A" * 47, b"B" * 48):
        assert service.encrypt_manual(data) == service.encrypt(data)
    assert discover_prefix(service.encrypt_manual, 16) == alignment
    assert (
        PrefixedByteAtATimeAttacker(service.encrypt_manual, manual=True).recover()
        == secret
    )


def test_prefix_attack_ignores_repetition_in_the_secret():
    secret = b"B" * 64 + b"C" * 48 + bytes(range(256))
    for prefix in (b"", b"B" * 49, b"C" * 65, bytes(range(256)) * 2 + b"x"):
        service = PrefixedSuffixOracle(secret, key=bytes(16), prefix=prefix)
        assert PrefixedByteAtATimeAttacker(service.encrypt).recover() == secret


def test_suffix_attacks_reject_non_ecb_or_unstable_services():
    def cbc(data):
        return aes128_cbc_encrypt(pkcs7_pad(data + b"secret"), bytes(16), bytes(16))

    with pytest.raises(ValueError):
        ByteAtATimeAttacker(cbc).recover()
    with pytest.raises(ValueError):
        discover_prefix(cbc, 16)
    with pytest.raises(ValueError):
        discover_block_size(lambda data: bytes(16))
    entropy = FixtureEntropy(b"rotating keys")

    def rotating(data):
        return SuffixOracle(b"secret", key=entropy.bytes(16)).encrypt(data)

    with pytest.raises(ValueError):
        ByteAtATimeAttacker(rotating).recover()


def test_profile_splice_requires_two_encryption_queries_and_no_decryption_access():
    assert parse_cookie("foo=bar&baz=qux&zap=zazzle") == {
        "foo": "bar",
        "baz": "qux",
        "zap": "zazzle",
    }
    assert profile_for("foo@bar.com") == "email=foo@bar.com&uid=10&role=user"
    for bad in ("a=1&a=2", "a=b=c", "=empty", "missing", ""):
        with pytest.raises(ValueError):
            parse_cookie(bad)
    for seed in range(32):
        service = ProfileService(key=FixtureEntropy(bytes([seed])).bytes(16))
        assert service.decrypt(service.encrypt("x&role=admin")).role == "user"
        for email in ("x&role=admin", "élève@example.org", "A" * 13):
            assert service.encrypt_manual(email) == service.encrypt(email)
            assert service.decrypt_manual(service.encrypt_manual(email)) == (
                service.decrypt(service.encrypt(email))
            )
        calls = []

        def query(email, service=service, calls=calls):
            calls.append(email)
            return service.encrypt(email)

        forged = forge_profile(query)
        assert len(calls) == 2
        assert service.decrypt(forged) == Profile("A" * 13, 10, "admin")
        manual_calls = []

        def manual_query(email, service=service, calls=manual_calls):
            calls.append(email)
            return service.encrypt_manual(email)

        manual_forged = forge_profile(manual_query, manual=True)
        assert len(manual_calls) == 2
        assert manual_forged == forged
        assert service.decrypt_manual(manual_forged) == Profile("A" * 13, 10, "admin")
        assert (
            service.decrypt(service.encrypt("élève@example.org")).email
            == "élève@example.org"
        )


def test_cbc_forgery_changes_only_previous_ciphertext_and_preserves_padding():
    for seed in range(32):
        entropy = FixtureEntropy(bytes([seed]))
        key, iv = entropy.bytes(16), entropy.bytes(16)
        service = CommentService(key=key, iv=iv)
        assert not service.is_admin(service.encrypt(ADMIN))
        assert quote_userdata_manual(ADMIN) == b"%3Badmin%3Dtrue%3B"
        for input_bytes in (b"", ADMIN, bytes(range(256)), b"A" * 47):
            assert service.encrypt_manual(input_bytes) == service.encrypt(input_bytes)
        observed = []

        def query(data, service=service, observed=observed):
            result = service.encrypt(data)
            observed.append((data, result))
            return result

        forged = forge_comment(query)
        assert len(observed) == 1
        _, original = observed[0]
        start = (len(PREFIX) + -len(PREFIX) % 16) // 16 * 16
        assert original[:start] == forged[:start]
        assert original[start + 16 :] == forged[start + 16 :]
        original_plain = aes128_cbc_decrypt(original, key, iv)
        forged_plain = aes128_cbc_decrypt(forged, key, iv)
        assert forged_plain[start + 16 : start + 32] == ADMIN + b"A" * 4
        assert forged_plain[start + 32 :] == original_plain[start + 32 :]
        assert pkcs7_unpad(forged_plain)
        assert service.is_admin(forged)
        manual_observed = []

        def manual_query(data, service=service, observed=manual_observed):
            result = service.encrypt_manual(data)
            observed.append((data, result))
            return result

        assert forge_comment(manual_query) == forged
        assert len(manual_observed) == 1
        assert service.is_admin_manual(forged)
        assert not service.is_admin_manual(service.encrypt_manual(ADMIN))
        assert not service.is_admin(b"x")
        assert not service.is_admin_manual(b"x")


@pytest.fixture(scope="module")
def csharp_cli():
    root = Path(__file__).resolve().parents[1]
    build = subprocess.run(
        ["dotnet", "build", str(root / "CSharp")],
        cwd=root,
        capture_output=True,
    )
    if build.returncode:
        if (
            b"Value cannot be null. (Parameter 'path1')"
            not in build.stdout + build.stderr
        ):
            build.check_returncode()
        subprocess.run(
            ["dotnet", "build", str(root / "CSharp"), "--no-restore"],
            cwd=root,
            capture_output=True,
            check=True,
        )
    return ["dotnet", str(root / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll")]


def test_csharp_python_byte_parity_for_all_set2_results(csharp_cli, tmp_path):
    key = bytes(range(16))
    profile_service = ProfileService(key=key)
    profile_ciphertext = forge_profile(profile_service.encrypt)
    profile = profile_service.decrypt(profile_ciphertext)
    comments = CommentService(key=key, iv=bytes(16))
    forged = forge_comment(comments.encrypt)
    prefixed = PrefixedSuffixOracle(key=key, prefix=bytes(range(53)))
    alignment = discover_prefix(prefixed.encrypt, 16)
    expected = {
        "challenge9": {"padded_hex": pkcs7_pad(b"YELLOW SUBMARINE", 20).hex()},
        "challenge10": {
            "plaintext_hex": aes128_cbc_decrypt(
                read_base64(DATA / "10.txt"), KEY, IV
            ).hex()
        },
        "challenge11": {
            "ecb_hex": EncryptionOracle(FixtureEntropy(mode=0))
            .encrypt(b"A" * 64)
            .hex(),
            "cbc_hex": EncryptionOracle(FixtureEntropy(mode=1))
            .encrypt(b"A" * 64)
            .hex(),
            "detections": [
                detect_mode(EncryptionOracle(FixtureEntropy(mode=m)).encrypt).value
                for m in (0, 1)
            ],
        },
        "challenge12": {"secret_hex": DEFAULT_SECRET.hex()},
        "challenge13": {
            "email": profile.email,
            "uid": profile.uid,
            "role": profile.role,
            "ciphertext_hex": profile_ciphertext.hex(),
        },
        "challenge14": {
            "secret_hex": PrefixedByteAtATimeAttacker(prefixed.encrypt).recover().hex(),
            "prefix_length": alignment.prefix_length,
            "padding": alignment.padding,
            "skip_blocks": alignment.skip_blocks,
        },
        "challenge15": {
            "plaintext_hex": b"ICE ICE BABY".hex(),
            "invalid_rejected": True,
        },
        "challenge16": {
            "direct_admin": comments.is_admin(comments.encrypt(ADMIN)),
            "forged_admin": comments.is_admin(forged),
            "ciphertext_hex": forged.hex(),
        },
    }
    actual = subprocess.run(
        [*csharp_cli, "--set", "2", "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(actual.stdout) == expected


@pytest.mark.parametrize("episode", [None, *(f"2.{n}" for n in range(9, 17))])
def test_set2_cli_selection_matches_python(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, "--set", "2", *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    for module, selection in (("Python.Set2", args), ("Python", ["--set", "2", *args])):
        expected = subprocess.run(
            [sys.executable, "-m", module, *selection],
            cwd=root,
            capture_output=True,
            check=True,
        )
        assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
            b"\r\n", b"\n"
        )


@pytest.mark.parametrize(
    "args",
    [["--set", "2", "1.1"], ["--set", "1", "2.9"], ["--set", "999"], ["2.17"]],
)
def test_reviewed_runners_reject_unknown_or_excluded_challenges(
    csharp_cli, tmp_path, args
):
    root = Path(__file__).resolve().parents[1]
    for command, cwd in (
        ([*csharp_cli, *args], tmp_path),
        ([sys.executable, "-m", "Python", *args], root),
    ):
        result = subprocess.run(command, cwd=cwd, capture_output=True)
        assert result.returncode == 2
        assert result.stdout == b""
        assert result.stderr


def test_root_runners_and_set_filter_check_the_same_episodes(csharp_cli, tmp_path):
    root = Path(__file__).resolve().parents[1]
    for selection, episodes in (
        (
            [],
            [
                *(f"1.{n}" for n in range(1, 9)),
                *(f"2.{n}" for n in range(9, 17)),
                *(f"3.{n}" for n in range(17, 25)),
                *(f"4.{n}" for n in range(25, 33)),
                *(f"5.{n}" for n in range(33, 41)),
                *(f"6.{n}" for n in range(41, 49)),
                *(f"7.{n}" for n in range(49, 57)),
            ],
        ),
        (["--set", "2"], [f"2.{n}" for n in range(9, 17)]),
    ):
        expected = "".join(f"{episode}: passed\n" for episode in episodes)
        for command, cwd in (
            ([*csharp_cli, *selection, "--all"], tmp_path),
            ([sys.executable, "-m", "Python", *selection, "--all"], root),
        ):
            result = subprocess.run(
                command, cwd=cwd, capture_output=True, text=True, check=True
            )
            assert result.stdout == expected
