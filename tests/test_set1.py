"""Official vectors, algorithm boundaries, and independent Set 1 checks."""

import importlib
import json
import random
import subprocess
import sys
from fractions import Fraction
from hashlib import sha256
from pathlib import Path

import pytest

from Python.data import DATA, read_base64
from Python.Set1.aes128_manual import INV_SBOX, SBOX, decrypt_block, encrypt_block
from Python.Set1.Solution1_2 import encode_hex_manual
from Python.Set1.Solution1_3 import (
    EXPECTED_PLAINTEXT,
    break_single_byte_xor,
    break_single_byte_xor_manual,
    byte_score,
    english_score,
    rank_single_byte_xor,
    single_byte_xor,
)
from Python.Set1.Solution1_4 import (
    detect_single_byte_xor,
    detect_single_byte_xor_manual,
)
from Python.Set1.Solution1_4 import (
    solve_manual as solve_challenge4_manual,
)
from Python.Set1.Solution1_5 import KEY, PLAINTEXT, repeating_key_xor
from Python.Set1.Solution1_6 import (
    EXPECTED_PLAINTEXT_SHA256,
    break_repeating_key_xor,
    break_repeating_key_xor_manual,
    hamming_distance,
    hamming_distance_manual,
    minimal_period,
    normalized_distance,
    normalized_distance_manual,
)
from Python.Set1.Solution1_7 import (
    EXPECTED_RAW_SHA256,
    aes128_ecb_decrypt,
    aes128_ecb_decrypt_manual,
    aes128_ecb_encrypt,
    aes128_ecb_encrypt_manual,
)
from Python.Set1.Solution1_7 import (
    solve_manual as solve_challenge7_manual,
)
from Python.Set1.Solution1_8 import (
    detect_ecb,
    detect_ecb_manual,
    repeated_block_pairs,
    repeated_block_pairs_manual,
)
from Python.Set1.Solution1_8 import (
    solve_manual as solve_challenge8_manual,
)


@pytest.mark.parametrize("number", range(1, 9))
def test_every_official_challenge(number):
    module = importlib.import_module(f"Python.Set1.Solution1_{number}")
    assert getattr(module, f"challenge{number}")()


def test_all_byte_keys_recover_the_same_english_and_search_is_exhaustive():
    for key in range(256):
        cipher = single_byte_xor(EXPECTED_PLAINTEXT, key)
        candidates = rank_single_byte_xor(cipher)
        assert len(candidates) == 256
        assert {candidate.key for candidate in candidates} == set(range(256))
        assert candidates[0].key == key
        assert candidates[0].plaintext == EXPECTED_PLAINTEXT
        assert break_single_byte_xor_manual(cipher) == candidates[0]
        assert all(candidate.score <= candidates[0].score for candidate in candidates)
    assert english_score(b"abc") == -1138
    assert byte_score(92) == -1000  # A backslash is not common English punctuation.
    assert all(byte_score(value) == -550 for value in b".,;:!?'\"-")
    with pytest.raises(ValueError):
        break_single_byte_xor(b"")
    with pytest.raises(ValueError):
        break_single_byte_xor_manual(b"")
    tied = bytes(range(256))
    assert break_single_byte_xor_manual(tied).key == 0
    assert break_single_byte_xor_manual(tied) == break_single_byte_xor(tied)
    for key in (-1, 256):
        with pytest.raises(ValueError):
            single_byte_xor(b"x", key)


def test_line_search_normalizes_lengths_and_preserves_stable_ties():
    short = single_byte_xor(EXPECTED_PLAINTEXT, 9)
    long = single_byte_xor(EXPECTED_PLAINTEXT * 2, 23)
    result = detect_single_byte_xor([short.hex(), long.hex()])
    assert result.line_index == 0
    assert result.result.key == 9
    assert detect_single_byte_xor_manual([short.hex(), long.hex()]) == result
    for lines in ([], [""], ["00 01"], ["x"]):
        with pytest.raises(ValueError):
            detect_single_byte_xor(lines)
        with pytest.raises(ValueError):
            detect_single_byte_xor_manual(lines)


def test_manual_line_search_matches_reference_on_binary_inputs():
    rng = random.Random(104)
    for count in range(1, 10):
        lines = [rng.randbytes(rng.randint(1, 80)).hex() for _ in range(count)]
        assert detect_single_byte_xor_manual(lines) == detect_single_byte_xor(lines)
    official = solve_challenge4_manual()
    assert official.line_index == 170
    assert official.result.key == 0x35
    assert official.result.plaintext == b"Now that the party is jumping\n"


def test_repeating_xor_binary_involution_and_chunk_offsets():
    rng = random.Random(5)
    for length in range(514):
        data = rng.randbytes(length)
        key = rng.randbytes(1 + length % 40)
        offset = rng.randrange(2**63)
        expected = bytes(
            value ^ key[(offset + i) % len(key)] for i, value in enumerate(data)
        )
        result = repeating_key_xor(data, key, offset=offset)
        assert result == expected
        assert encode_hex_manual(result) == result.hex()
        assert repeating_key_xor(result, key, offset=offset) == data
        split = length // 2
        assert (
            repeating_key_xor(data[:split], key, offset=offset)
            + repeating_key_xor(data[split:], key, offset=offset + split)
        ) == result
    with pytest.raises(ValueError):
        repeating_key_xor(b"", b"")
    with pytest.raises(ValueError):
        repeating_key_xor(b"x", KEY, offset=-1)
    assert repeating_key_xor(b"", KEY) == b""
    assert repeating_key_xor(PLAINTEXT, KEY)[39] == PLAINTEXT[39] ^ KEY[0]


def test_hamming_distance_counts_bits_not_characters_or_bytes():
    assert hamming_distance(b"this is a test", b"wokka wokka!!!") == 37
    for a in range(256):
        for b in range(256):
            expected = sum((a >> bit & 1) != (b >> bit & 1) for bit in range(8))
            assert hamming_distance(bytes([a]), bytes([b])) == expected
            assert hamming_distance_manual(bytes([a]), bytes([b])) == expected
    assert hamming_distance(b"", b"") == 0
    assert hamming_distance_manual(b"", b"") == 0
    with pytest.raises(ValueError):
        hamming_distance(b"x", b"")
    with pytest.raises(ValueError):
        hamming_distance_manual(b"x", b"")
    assert normalized_distance(b"\0" * 3 + b"\xff" * 3 + b"\0", 3) == 8
    assert normalized_distance_manual(b"\0" * 3 + b"\xff" * 3 + b"\0", 3) == (24, 3)
    assert normalized_distance(b"\0\0\xff\xff\0\0", 2) == Fraction(16, 3)
    assert normalized_distance_manual(b"\0\0\xff\xff\0\0", 2) == (32, 6)
    for size, count in ((0, 8), (10, 8), (2, 1), (2, 257)):
        with pytest.raises(ValueError):
            normalized_distance(b"1234", size, sample_blocks=count)
        with pytest.raises(ValueError):
            normalized_distance_manual(b"1234", size, sample_blocks=count)


def test_repeating_key_columns_recover_arbitrary_binary_keys():
    from Python.Set1.Solution1_6 import solve

    plaintext = solve().plaintext
    rng = random.Random(6)
    for length in (2, 3, 7, 16, 29, 40):
        key = rng.randbytes(length)
        ciphertext = repeating_key_xor(plaintext * 2, key)
        recovered = break_repeating_key_xor(
            ciphertext, min_key_size=length, max_key_size=length, candidates=1
        )
        assert recovered.key == key
        assert recovered.plaintext == plaintext * 2
        manual = break_repeating_key_xor_manual(
            ciphertext, min_key_size=length, max_key_size=length, candidates=1
        )
        assert manual.key == recovered.key
        assert manual.plaintext == recovered.plaintext
    assert minimal_period(b"ICEICEICE") == b"ICE"
    assert minimal_period(b"ICExICE") == b"ICExICE"
    for options in ({}, {"min_key_size": 0}, {"candidates": 0}, {"sample_blocks": 1}):
        with pytest.raises(ValueError):
            break_repeating_key_xor(b"", **options)
        with pytest.raises(ValueError):
            break_repeating_key_xor_manual(b"", **options)


def test_aes128_nist_ecb_vectors_and_raw_padding_contract():
    # NIST SP 800-38A, F.1.1 and F.1.2.
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710"
    )
    ciphertext = bytes.fromhex(
        "3ad77bb40d7a3660a89ecaf32466ef97"
        "f5d3d58503b9699de785895a96fdbaaf"
        "43b1cd7f598ece23881b00e3ed030688"
        "7b0c785e27e8ad3f8223207104725dd4"
    )
    assert aes128_ecb_encrypt(plaintext, key) == ciphertext
    assert aes128_ecb_decrypt(ciphertext, key) == plaintext
    assert aes128_ecb_encrypt_manual(plaintext, key) == ciphertext
    assert aes128_ecb_decrypt_manual(ciphertext, key) == plaintext
    assert aes128_ecb_encrypt(b"", key) == aes128_ecb_decrypt(b"", key) == b""
    assert (
        aes128_ecb_encrypt_manual(b"", key)
        == aes128_ecb_decrypt_manual(b"", key)
        == b""
    )
    for size in (0, 1, 15, 17, 24, 32):
        with pytest.raises(ValueError):
            aes128_ecb_decrypt(ciphertext, bytes(size))
        with pytest.raises(ValueError):
            aes128_ecb_decrypt_manual(ciphertext, bytes(size))
    for length in (1, 15, 17, 31):
        with pytest.raises(ValueError):
            aes128_ecb_decrypt(bytes(length), key)
        with pytest.raises(ValueError):
            aes128_ecb_encrypt(bytes(length), key)
        with pytest.raises(ValueError):
            aes128_ecb_decrypt_manual(bytes(length), key)
        with pytest.raises(ValueError):
            aes128_ecb_encrypt_manual(bytes(length), key)
    from Python.Set1.Solution1_7 import KEY as challenge_key

    raw = aes128_ecb_decrypt(read_base64(DATA / "7.txt"), challenge_key)
    assert raw[-4:] == b"\x04" * 4
    assert sha256(raw).hexdigest() == EXPECTED_RAW_SHA256
    assert sha256(raw[:-4]).hexdigest() == EXPECTED_PLAINTEXT_SHA256
    assert aes128_ecb_encrypt(raw, challenge_key) == read_base64(DATA / "7.txt")
    assert solve_challenge7_manual() == raw
    assert aes128_ecb_encrypt_manual(raw, challenge_key) == read_base64(DATA / "7.txt")


def test_manual_aes_matches_fips_and_random_library_blocks():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert encrypt_block(plaintext, key) == ciphertext
    assert decrypt_block(ciphertext, key) == plaintext
    assert all(INV_SBOX[SBOX[value]] == value for value in range(256))
    rng = random.Random(107)
    for blocks in range(17):
        random_key = rng.randbytes(16)
        data = rng.randbytes(16 * blocks)
        encrypted = aes128_ecb_encrypt_manual(data, random_key)
        assert encrypted == aes128_ecb_encrypt(data, random_key)
        assert aes128_ecb_decrypt_manual(encrypted, random_key) == data


def test_ecb_detects_equal_aligned_blocks_including_nonadjacent_repetitions():
    a, b = bytes(range(16)), bytes(reversed(range(16)))
    for count in range(21):
        assert repeated_block_pairs(a * count) == count * (count - 1) // 2
        assert repeated_block_pairs_manual(a * count) == count * (count - 1) // 2
    assert repeated_block_pairs(a + b + a) == 1
    assert repeated_block_pairs_manual(a + b + a) == 1
    assert repeated_block_pairs(a + b) == 0
    assert detect_ecb([]) == []
    assert detect_ecb_manual([]) == []
    lines = [(a + b).hex(), (a * 4).hex(), (a + b + a).hex()]
    detected = detect_ecb(lines)
    assert detect_ecb_manual(lines) == detected
    assert [(item.line_index, item.collision_pairs) for item in detected] == [
        (1, 6),
        (2, 1),
    ]
    for data, size in ((b"x", 16), (b"", 0), (b"x", -1)):
        with pytest.raises(ValueError):
            repeated_block_pairs(data, size)
        with pytest.raises(ValueError):
            repeated_block_pairs_manual(data, size)
    rng = random.Random(108)
    for count in range(1, 12):
        blocks = [rng.randbytes(16) for _ in range(4)]
        lines = [
            b"".join(rng.choice(blocks) for _ in range(count)).hex() for _ in range(8)
        ]
        assert detect_ecb_manual(lines) == detect_ecb(lines)
    official = solve_challenge8_manual()
    assert len(official) == 1
    assert (official[0].line_index, official[0].collision_pairs) == (132, 6)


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


@pytest.mark.parametrize("episode", [None, *(f"1.{n}" for n in range(1, 9))])
def test_csharp_cli_matches_python_for_every_episode(csharp_cli, tmp_path, episode):
    root = Path(__file__).resolve().parents[1]
    args = [] if episode is None else [episode]
    actual = subprocess.run(
        [*csharp_cli, *args],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    expected = subprocess.run(
        [sys.executable, "-m", "Python.Set1", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )
    assert actual.stdout.replace(b"\r\n", b"\n") == expected.stdout.replace(
        b"\r\n", b"\n"
    )


@pytest.mark.parametrize("args", [["1.9"], ["2.1"], ["unknown"], ["1.1", "extra"]])
def test_csharp_cli_rejects_invalid_selection(csharp_cli, tmp_path, args):
    actual = subprocess.run([*csharp_cli, *args], cwd=tmp_path, capture_output=True)
    assert actual.returncode == 2
    assert actual.stdout == b""
    assert b"Usage:" in actual.stderr


def test_csharp_and_python_return_identical_complete_results(csharp_cli):
    root = Path(__file__).resolve().parents[1]
    run = subprocess.run(
        [*csharp_cli, "--set", "1", "--json"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    # Build output can precede application output on some SDKs.
    actual = json.loads(
        next(line for line in run.stdout.splitlines() if line.startswith("{"))
    )
    from Python.Set1 import (
        Solution1_1,
        Solution1_2,
        Solution1_3,
        Solution1_4,
        Solution1_6,
        Solution1_7,
        Solution1_8,
    )

    single = Solution1_3.break_single_byte_xor(bytes.fromhex(Solution1_3.INPUT_HEX))
    detected = Solution1_4.solve()
    repeating = Solution1_6.solve()
    expected = {
        "byte_scores": [byte_score(value) for value in range(256)],
        "challenge1": {"base64": Solution1_1.hex_to_base64(Solution1_1.INPUT_HEX)},
        "challenge2": {
            "plaintext_hex": Solution1_2.xor_hex(
                Solution1_2.LEFT_HEX, Solution1_2.RIGHT_HEX
            )
        },
        "challenge3": {"key": single.key, "plaintext_hex": single.plaintext.hex()},
        "challenge4": {
            "line_index": detected.line_index,
            "key": detected.result.key,
            "plaintext_hex": detected.result.plaintext.hex(),
        },
        "challenge5": {"ciphertext_hex": repeating_key_xor(PLAINTEXT, KEY).hex()},
        "challenge6": {
            "key_hex": repeating.key.hex(),
            "plaintext_hex": repeating.plaintext.hex(),
        },
        "challenge7": {"plaintext_hex": Solution1_7.solve().hex()},
        "challenge8": {
            "candidates": [
                {
                    "line_index": item.line_index,
                    "ciphertext_hex": item.ciphertext.hex(),
                    "collision_pairs": item.collision_pairs,
                }
                for item in Solution1_8.solve()
            ]
        },
    }
    assert actual == expected


@pytest.mark.parametrize("number", (4, 6, 7, 8))
def test_official_dataset_manifest(number):
    manifest = json.loads((DATA / "set1-manifest.json").read_text(encoding="utf-8"))
    item = next(row for row in manifest["files"] if row["challenge"] == number)
    data = (DATA / f"{number}.txt").read_bytes().replace(b"\r\n", b"\n")
    assert sha256(data).hexdigest() == item["sha256"]
    assert len(data) == item["bytes"]
    assert len(data.splitlines()) == item["lines"]
