"""Verify actual 4K export transparency with synthetic 1080p camera footage."""

import json
import math
import struct
import subprocess
import wave
from dataclasses import replace

import av
from PIL import Image, ImageDraw

from manimext.plan import ROOT, Cue, load_plan
from manimext.production import ffmpeg, file_hash, finish, plan_hash, probe_video

plan = replace(
    load_plan("1.1"),
    episode="test-transparency",
    title="SYNTHETIC MATTE TEST",
    cues=(Cue("test", "Transparency", 2, "Synthetic matte test.", ""),),
)
folder = ROOT / "outputs" / plan.episode
folder.mkdir(parents=True, exist_ok=True)
video = folder / "animation.mp4"
subprocess.run(
    [
        ffmpeg(),
        "-y",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        "color=c=0x304080:s=3840x2160:r=30:d=2",
        "-an",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        str(video),
    ],
    check=True,
)

clips = []
for index, (name, color, start, end) in enumerate(
    (("green", (0, 255, 0), 0, 0.6), ("blue", (0, 0, 255), 1.2, 2))
):
    # Broad background plus black foreground: removing black would fail this.
    image = Image.new("RGB", (1920, 1080), color)
    draw = ImageDraw.Draw(image)
    draw.rectangle((200, 200, 600, 800), fill=(0, 0, 0))
    draw.rectangle((850, 200, 1300, 800), fill=(255, 0, 0))
    path = folder / (name + ".png")
    image.save(path)
    camera = folder / ("camera-" + str(index + 1) * 32 + ".webm")
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-loop",
            "1",
            "-i",
            str(path),
            "-t",
            "2",
            "-r",
            "30",
            "-an",
            "-c:v",
            "libvpx-vp9",
            "-deadline",
            "realtime",
            "-cpu-used",
            "8",
            "-b:v",
            "8M",
            str(camera),
        ],
        check=True,
    )
    clips.append(
        {
            "file": camera.name,
            "sha256": file_hash(camera),
            "media_start": start,
            "media_end": end,
            "source_in": 0.2,
            "matte": {
                "type": "chroma_key",
                "color": "#00ff00" if name == "green" else "#0000ff",
                "similarity": 0.12,
                "blend": 0.08,
                "spill": 0.5,
            },
        }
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
take.with_suffix(".json").write_text(
    json.dumps(
        {
            "plan_sha256": plan_hash(plan),
            "audio_sha256": file_hash(take),
            "coverage_seconds": 2,
            "largest_gap_seconds": 0,
            "camera": {"enabled": True, "corner": "bottom-right", "clips": clips},
        }
    ),
    encoding="utf-8",
)
captions = folder / "synthetic.srt"
captions.write_text(
    "1\n00:00:00,000 --> 00:00:02,000\nSynthetic matte test.\n", encoding="utf-8"
)
result = finish(plan, video, take, captions)
assert probe_video(result)["width"] == 3840
checked = []
with av.open(str(result)) as output:
    assert len(output.streams.audio) == 1 and len(output.streams.subtitles) == 1
    for frame in output.decode(video=0):
        now = float(frame.time)
        for target in (0.3, 0.9, 1.5):
            if target in checked or now < target:
                continue
            rgb = frame.to_ndarray(format="rgb24")
            # Camera origin 3024,1680; native 1080p scales by .4.
            black, red, transparent = rgb[1880, 3184], rgb[1880, 3444], rgb[1740, 3720]
            if target != 0.9:
                assert max(black) < 12, (target, black)
                assert int(red[0]) > 230 and max(red[1:]) < 15, (target, red)
            else:
                assert (
                    max(
                        abs(int(x) - int(y))
                        for x, y in zip(black, transparent, strict=True)
                    )
                    < 6
                )
            reference = rgb[500, 500]
            assert (
                max(
                    abs(int(x) - int(y))
                    for x, y in zip(transparent, reference, strict=True)
                )
                < 6
            ), (target, transparent, reference)
            # No rectangular teal border around a keyed person.
            border = rgb[1681, 3025]
            assert (
                max(
                    abs(int(x) - int(y)) for x, y in zip(border, reference, strict=True)
                )
                < 8
            ), (
                target,
                border,
            )
            if target == 0.3:
                image = Image.fromarray(rgb)
                image.save(folder / "verified-4k-frame.png")
                image.resize((1280, 720)).save(folder / "verified-preview-frame.png")
            checked.append(target)
assert len(checked) == 3
print(
    "Transparent 4K delivery passed: green and blue cutouts, black foreground, "
    "no box/border, retake gap, audio and captions."
)
