from pathlib import Path

import pytest

from manimext.transcript import compare, read_srt


def test_actual_srt_preserves_time_and_multiline_text(tmp_path: Path):
    path = tmp_path / "actual.srt"
    path.write_text(
        "1\n00:00:01,250 --> 00:00:02,500\nHexadecimal\nbecomes bytes.\n\n"
        "2\n00:00:03,000 --> 00:00:04,000\nBase64 follows.\n",
        encoding="utf-8",
    )
    entries = read_srt(path)
    assert entries[0] == {
        "start": 1.25,
        "end": 2.5,
        "text": "Hexadecimal becomes bytes.",
    }
    assert len(entries) == 2


@pytest.mark.parametrize(
    "content",
    [
        "The written plan is not a timed transcript.",
        "1\n00:00:02,000 --> 00:00:01,000\nBackward.",
        "1\n00:62:00,000 --> 00:62:02,000\nInvalid minute.",
    ],
)
def test_invalid_captions_are_rejected(tmp_path, content):
    path = tmp_path / "invalid.srt"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        read_srt(path)


def test_review_flags_terms_without_claiming_pronunciation_accuracy():
    assert compare("Hexadecimal to bytes.", "hexadecimal to bites!") == [
        {"kind": "replace", "script": "bytes", "transcript": "bites"}
    ]
    assert compare("Base64.", "BASE64!") == []
