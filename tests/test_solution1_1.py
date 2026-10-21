import random
from base64 import b64encode

import pytest

from manimext.plan import ROOT, load_plan
from manimext.source import region
from Python.Set1.Solution1_1 import (
    EXPECTED_BASE64,
    INPUT_HEX,
    challenge1,
    decode_base64_manual,
    decode_hex,
    decode_hex_manual,
    encode_base64,
    hex_to_base64,
    hex_to_base64_manual,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ],
)
def test_rfc4648_vectors(raw, expected):
    assert decode_base64_manual(expected) == raw
    assert encode_base64(raw) == expected
    assert hex_to_base64(raw.hex()) == expected
    assert hex_to_base64(raw.hex().upper()) == expected
    assert decode_hex_manual(raw.hex()) == raw
    assert hex_to_base64_manual(raw.hex()) == expected
    assert hex_to_base64_manual(raw.hex().upper()) == expected


def test_challenge_vector():
    assert len(decode_hex(INPUT_HEX)) == 48
    assert hex_to_base64(INPUT_HEX) == EXPECTED_BASE64
    assert hex_to_base64_manual(INPUT_HEX) == EXPECTED_BASE64
    assert challenge1()


def test_arbitrary_binary_and_chunk_boundaries():
    random_bytes = random.Random(1)
    for length in range(514):
        data = random_bytes.randbytes(length)
        expected = b64encode(data).decode("ascii")
        assert encode_base64(data) == expected
        assert decode_base64_manual(expected) == data
        assert hex_to_base64(data.hex()) == expected
        assert decode_hex_manual(data.hex()) == data
        assert hex_to_base64_manual(data.hex()) == expected
    data = bytes(range(256))
    assert encode_base64(data) == b64encode(data).decode("ascii")
    assert decode_base64_manual(encode_base64(data)) == data
    assert hex_to_base64_manual(data.hex().upper()) == b64encode(data).decode("ascii")
    assert "\n" not in encode_base64(data)


@pytest.mark.parametrize(
    "malformed", ["0", "gg", "0x49", "49 27", "ï¼”ï¼™", "\n", "  "]
)
def test_reject_malformed_hex(malformed):
    with pytest.raises(ValueError):
        decode_hex(malformed)
    with pytest.raises(ValueError):
        decode_hex_manual(malformed)
    with pytest.raises(ValueError):
        hex_to_base64_manual(malformed)


@pytest.mark.parametrize(
    "malformed",
    ["Z", "Zg=", "=g==", "Z===", "Zh==", "Zm9=", "Zg==Zg==", "Zm9v=", "Zm9?", "Zm9v\n"],
)
def test_reject_noncanonical_base64(malformed):
    with pytest.raises(ValueError):
        decode_base64_manual(malformed)


def test_script_is_contiguous_and_source_listings_are_real():
    plan = load_plan("1.1")
    assert plan.duration >= 5 * 60
    timeline = plan.timeline()
    assert timeline[0]["start"] == 0
    assert all(
        left["end"] == right["start"]
        for left, right in zip(timeline, timeline[1:], strict=False)
    )
    assert timeline[-1]["end"] == plan.duration
    assert all(cue["title"] in plan.youtube_description() for cue in timeline)
    assert plan.links["specification"] == "https://www.rfc-editor.org/info/rfc4648/"
    assert "def hex_to_base64" in region(ROOT / "Python/Set1/Solution1_1.py", "library")
    assert "Convert.FromHexString" in region(
        ROOT / "CSharp/Set1/Solution1_1.cs", "library"
    )
    assert "theorem block_roundtrip" in region(ROOT / "lean/Solution1_1.lean", "block")
