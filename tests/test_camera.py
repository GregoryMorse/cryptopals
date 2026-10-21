from pathlib import Path

import pytest

from manimext.camera import camera_clips, camera_matte, matte_filter, overlay_filter
from manimext.production import file_hash


def test_camera_requires_unchanged_local_media(tmp_path):
    path = tmp_path / ("camera-" + "a" * 32 + ".webm")
    path.write_bytes(b"fixture")
    clip = {
        "file": path.name,
        "sha256": file_hash(path),
        "media_start": 1,
        "media_end": 3,
        "source_in": 0.5,
    }
    camera = {"enabled": True, "clips": [clip]}
    result = camera_clips(camera, tmp_path, 5)
    assert result[0]["path"] == path
    assert result[0]["source_in"] == 0.5
    path.write_bytes(b"modified")
    with pytest.raises(ValueError, match="missing or changed"):
        camera_clips(camera, tmp_path, 5)


@pytest.mark.parametrize(
    "field,value",
    [
        ("file", "../camera.webm"),
        ("media_start", -1),
        ("media_end", 6),
        ("source_in", float("nan")),
    ],
)
def test_camera_rejects_invalid_placements(tmp_path, field, value):
    path = tmp_path / ("camera-" + "b" * 32 + ".webm")
    path.write_bytes(b"fixture")
    clip = {
        "file": path.name,
        "sha256": file_hash(path),
        "media_start": 0,
        "media_end": 5,
        "source_in": 0,
    }
    clip[field] = value
    with pytest.raises(ValueError):
        camera_clips({"enabled": True, "clips": [clip]}, tmp_path, 5)


def test_camera_can_be_disabled():
    assert camera_clips({"enabled": False}, Path("."), 5) == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("color", "#000000"),
        ("type", "arbitrary-filter"),
        ("similarity", float("nan")),
        ("blend", -1),
        ("spill", float("inf")),
    ],
)
def test_camera_rejects_unsafe_mattes(field, value):
    matte = {"type": "chroma_key", "color": "#00ff00"}
    matte[field] = value
    with pytest.raises(ValueError):
        camera_matte(matte)


@pytest.mark.parametrize("blue", [False, True])
def test_real_ffmpeg_matte_preserves_black_and_feathers_edges(blue):
    import subprocess

    from manimext.production import ffmpeg

    color = "#0000ff" if blue else "#00ff00"
    background = [0, 0, 255, 255] if blue else [0, 255, 0, 255]
    edge = [45, 45, 210, 255] if blue else [45, 210, 45, 255]
    pixels = bytes(background + [0, 0, 0, 255] + [255, 0, 0, 255] + edge)
    result = subprocess.run(
        [
            ffmpeg(),
            "-v",
            "error",
            "-f",
            "rawvideo",
            "-pixel_format",
            "rgba",
            "-video_size",
            "4x1",
            "-i",
            "pipe:0",
            "-vf",
            matte_filter({"type": "chroma_key", "color": color}).rstrip(","),
            "-frames:v",
            "1",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgba",
            "pipe:1",
        ],
        input=pixels,
        capture_output=True,
        check=True,
    ).stdout
    assert len(result) == 16
    assert result[3] == 0
    assert list(result[4:8]) == [0, 0, 0, 255]
    assert list(result[8:12]) == [255, 0, 0, 255]
    assert 178 <= result[15] <= 181
    assert result[14 if blue else 13] in {127, 128}


def test_keyed_clips_have_no_rectangular_border():
    clip = {
        "media_start": 0,
        "media_end": 1,
        "source_in": 0,
        "matte": {"type": "chroma_key", "color": "#00ff00"},
    }
    graph, _ = overlay_filter([clip], {})
    assert "colorkey" in graph and "drawbox" not in graph
    # Historical opaque sessions do not acquire transparency retroactively.
    clip.pop("matte")
    graph, _ = overlay_filter([clip], {})
    assert "colorkey" not in graph and "drawbox" in graph


def test_camera_segments_are_contiguous_and_latest_retake_wins():
    from manimext.camera import camera_segments

    original = {"media_start": 0.2, "media_end": 3.5, "source_in": 5}
    replacement = {"media_start": 1.25, "media_end": 2.2, "source_in": 0.4}
    segments = camera_segments([original, replacement], 4, 60)
    assert sum(s["frames"] for s in segments) == 240
    assert [s["clip"] for s in segments] == [
        None,
        original,
        replacement,
        original,
        None,
    ]
    assert [s["start"] for s in segments] == [0, 0.2, 1.25, 2.2, 3.5]
    assert (
        segments[3]["clip"]["source_in"]
        + segments[3]["start"]
        - original["media_start"]
        == 7
    )


def test_subframe_camera_boundaries_do_not_drop_film_frames():
    from manimext.camera import camera_segments

    segments = camera_segments(
        [
            {"media_start": 0.001, "media_end": 0.002},
            {"media_start": 0.021, "media_end": 0.951},
        ],
        1,
        60,
    )
    assert sum(s["frames"] for s in segments) == 60
    assert all(s["frames"] > 0 for s in segments)
