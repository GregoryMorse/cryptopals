"""Exercise the real export with synthetic fixtures, never a narration take."""

import json
import math
import struct
import subprocess
import wave
from dataclasses import replace

import av

from manimext.plan import ROOT, Cue, load_plan
from manimext.production import ffmpeg, file_hash, finish, plan_hash, probe_video

plan = replace(
    load_plan("1.1"),
    episode="test-export",
    title="SYNTHETIC EXPORT TEST",
    cues=(Cue("test", "Synthetic fixture", 2, "Synthetic pipeline test.", ""),),
)
folder = ROOT / "outputs" / "test-export"
folder.mkdir(parents=True, exist_ok=True)
video, camera = folder / "animation.mp4", folder / ("camera-" + "c" * 32 + ".webm")
for path, color, dimensions, codec in ((video, "0x0b1020", "3840x2160", "libx264"),):
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            f"color=c={color}:s={dimensions}:r=30:d=2",
            "-an",
            "-c:v",
            codec,
            "-pix_fmt",
            "yuv420p",
            str(path),
        ],
        check=True,
    )
subprocess.run(
    [
        ffmpeg(),
        "-y",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        "color=c=red:s=1920x1080:r=30:d=1",
        "-f",
        "lavfi",
        "-i",
        "color=c=0x00ff00:s=1920x1080:r=30:d=1",
        "-filter_complex",
        "[0:v][1:v]concat=n=2:v=1:a=0[camera]",
        "-map",
        "[camera]",
        "-an",
        "-c:v",
        "libvpx",
        str(camera),
    ],
    check=True,
)
take = folder / "synthetic.wav"
with wave.open(str(take), "wb") as output:
    output.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
    output.writeframes(
        b"".join(
            struct.pack("<h", round(1500 * math.sin(2 * math.pi * 220 * t / 48000)))
            for t in range(96000)
        )
    )
# A chapter retake leaves a camera-free gap. The retained tail uses source_in.
take.with_suffix(".json").write_text(
    json.dumps(
        {
            "plan_sha256": plan_hash(plan),
            "audio_sha256": file_hash(take),
            "coverage_seconds": 2,
            "largest_gap_seconds": 0,
            "camera": {
                "enabled": True,
                "corner": "bottom-right",
                "clips": [
                    {
                        "file": camera.name,
                        "sha256": file_hash(camera),
                        "media_start": 0,
                        "media_end": 0.6,
                        "source_in": 0,
                    },
                    {
                        "file": camera.name,
                        "sha256": file_hash(camera),
                        "media_start": 1.2,
                        "media_end": 2,
                        "source_in": 1.2,
                    },
                ],
            },
        }
    ),
    encoding="utf-8",
)
captions = folder / "synthetic.srt"
captions.write_text(
    "1\n00:00:00,000 --> 00:00:02,000\nSynthetic pipeline test.\n", encoding="utf-8"
)
result = finish(plan, video, take, captions)
assert probe_video(result)["width"] == 3840
with av.open(str(result)) as output:
    assert len(output.streams.audio) == 1 and len(output.streams.subtitles) == 1
    checked = []
    for frame in output.decode(video=0):
        now = float(frame.time)
        for target in (0.3, 0.9, 1.5):
            if target not in checked and now >= target:
                pixel = frame.to_ndarray(format="rgb24")[1900, 3300]
                red = int(pixel[0]) > int(pixel[1]) + 100
                green = int(pixel[1]) > int(pixel[0]) + 100
                assert (red, green) == (target == 0.3, target == 1.5), (target, pixel)
                checked.append(target)
    assert len(checked) == 3
print(
    "Synthetic delivery passed: audio, captions, camera retakes, 4K with 1080p webcam."
)

# Captions can be added after actual transcription without blocking a private review.
uncaptioned = finish(plan, video, take, destination=folder / "uncaptioned")
with av.open(str(uncaptioned)) as output:
    assert len(output.streams.subtitles) == 0
    assert len(output.streams.audio) == 1
    times = [frame.time for frame in output.decode(video=0)]
    assert len(times) == 60 and all(
        a < b for a, b in zip(times, times[1:], strict=False)
    )
assert probe_video(uncaptioned)["duration"] == 2
print(
    "Uncaptioned private review export passed; frame counts and timestamps "
    "survive camera boundaries."
)
