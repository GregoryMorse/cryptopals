"""Rendering, audio finishing, and delivery without service credentials."""

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
import wave
from pathlib import Path

from manimext.plan import ROOT, VideoPlan


def plan_hash(plan: VideoPlan) -> str:
    recording_plan = {
        "episode": plan.episode,
        "cues": [
            {key: cue[key] for key in ("key", "start", "end", "narration")}
            for cue in plan.timeline()
        ],
    }
    value = json.dumps(recording_plan, sort_keys=True, ensure_ascii=True).encode()
    return hashlib.sha256(value).hexdigest()


def file_hash(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def output_dir(plan: VideoPlan) -> Path:
    folder = plan.root / "outputs" / plan.episode
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def current_video(plan: VideoPlan, label="preview") -> Path:
    folder = output_dir(plan)
    revision = folder / "renders" / plan_hash(plan)
    pointer = revision / f"{label}.json"
    candidates = []
    if pointer.is_file():
        name = json.loads(pointer.read_text(encoding="utf-8"))["file"]
        if Path(name).name != name:
            raise ValueError("Invalid render filename")
        candidates.append(revision / name)
    candidates.append(folder / f"{label}.mp4")
    for path in candidates:
        if (
            path.is_file()
            and abs(probe_video(path)["duration"] - plan.duration) <= 0.12
        ):
            return path
    raise FileNotFoundError(f"Render the current {label} first")


def ffmpeg() -> str:
    from manimext.settings import configured_tool

    configured = configured_tool("ffmpeg")
    if configured:
        return configured
    found = shutil.which("ffmpeg")
    if found:
        return found
    import imageio_ffmpeg

    return imageio_ffmpeg.get_ffmpeg_exe()


def tool_environment() -> dict[str, str]:
    env = os.environ.copy()
    from manimext.settings import latex_directory

    directory = latex_directory()
    if directory:
        env["PATH"] = str(directory) + os.pathsep + env.get("PATH", "")
        if "TinyTeX" in str(directory):
            env["TEXMFVAR"] = str(ROOT / ".tools" / "tex-var")
            env["TEXMFCONFIG"] = str(ROOT / ".tools" / "tex-config")
    return env


def export_plan(plan: VideoPlan) -> Path:
    folder = output_dir(plan)
    (folder / "metadata.json").write_text(
        json.dumps(plan.metadata(), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (folder / "script.md").write_text(plan.script(), encoding="utf-8")
    (folder / "youtube-description.txt").write_text(
        plan.youtube_description(), encoding="utf-8"
    )
    references = folder / "reference"
    references.mkdir(exist_ok=True)
    for cue in plan.cues:
        (references / f"{cue.key}.txt").write_text(cue.narration, encoding="utf-8")
    return folder


def probe_video(path: Path) -> dict:
    import av

    with av.open(str(path)) as video:
        stream = video.streams.video[0]
        duration = (
            float(stream.duration * stream.time_base)
            if stream.duration is not None
            else video.duration / 1_000_000
            if video.duration
            else None
        )
        if duration is None:
            # Browser MediaRecorder WebM files often omit duration headers.
            duration = max(
                (
                    float((packet.pts + (packet.duration or 0)) * packet.time_base)
                    for packet in video.demux(stream)
                    if packet.pts is not None
                ),
                default=0.0,
            )
        return {
            "duration": duration,
            "width": stream.width,
            "height": stream.height,
            "fps": float(stream.average_rate or 30),
        }


def render(plan: VideoPlan, quality="low", cue=None) -> Path:
    """Render short independent chapters, then join their identical video streams."""
    from concurrent.futures import ThreadPoolExecutor

    export_plan(plan)
    if cue is not None:
        return _render_clip(plan, quality, cue)
    workers = min(4, os.cpu_count() or 1)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        parts = list(
            pool.map(lambda item: _render_clip(plan, quality, item.key), plan.cues)
        )
    return _join_clips(plan, quality, parts)


def _join_clips(plan, quality, parts):
    folder = output_dir(plan) / "renders" / plan_hash(plan)
    name = "film" if quality == "high" else "preview"
    target = folder / f"{name}-{uuid.uuid4().hex[:12]}.mp4"
    listing = folder / f"concat-{uuid.uuid4().hex}.txt"
    listing.write_text(
        "\n".join(
            "file '" + path.as_posix().replace("'", "'\\''") + "'" for path in parts
        ),
        encoding="utf-8",
    )
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(listing),
            "-map",
            "0:v:0",
            "-c:v",
            "copy",
            "-an",
            "-movflags",
            "+faststart",
            str(target),
        ],
        check=True,
    )
    info = probe_video(target)
    expected = (3840, 2160, 60) if quality == "high" else (1280, 720, 30)
    if (info["width"], info["height"]) != expected[:2] or abs(
        info["fps"] - expected[2]
    ) > 0.02:
        raise RuntimeError(f"Unexpected render format: {info}")
    if abs(info["duration"] - plan.duration) > 0.12:
        raise RuntimeError(f"Joined chapters differ from the plan: {info}")
    pointer = folder / f"{name}.json"
    temporary = folder / f"{name}-{uuid.uuid4().hex}.json.tmp"
    temporary.write_text(
        json.dumps(
            {
                "file": target.name,
                "plan_sha256": plan_hash(plan),
                **info,
                "chapters": [
                    {"key": item.key, "file": path.name}
                    for item, path in zip(plan.cues, parts, strict=True)
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    temporary.replace(pointer)
    return target


def _render_clip(plan: VideoPlan, quality="low", cue=None) -> Path:
    folder = output_dir(plan) / "renders" / plan_hash(plan)
    folder.mkdir(parents=True, exist_ok=True)
    filename = (
        f"cue-{cue}-{quality}" if cue else ("film" if quality == "high" else "preview")
    )
    media_dir = folder / "manim" / filename
    cached_tex = folder / "manim" / "Tex"
    if cached_tex.is_dir() and not (media_dir / "Tex").exists():
        shutil.copytree(cached_tex, media_dir / "Tex")
    env = tool_environment()
    if cue:
        if cue not in {item.key for item in plan.cues}:
            raise ValueError(f"Unknown cue: {cue}")
        env["MANIMEXT_CUE"] = cue
    else:
        env.pop("MANIMEXT_CUE", None)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "manim",
            "-qk" if quality == "high" else "-qm",
            "--media_dir",
            str(media_dir),
            "--output_file",
            filename,
            str(plan.root / plan.source_file),
            plan.scene,
        ],
        cwd=plan.root,
        env=env,
        check=True,
    )
    resolution = "2160p60" if quality == "high" else "720p30"
    candidates = list((media_dir / "videos").glob(f"**/{resolution}/{filename}.mp4"))
    if len(candidates) != 1:
        raise RuntimeError(f"Expected one render, found {candidates}")
    target = folder / f"{filename}-{uuid.uuid4().hex[:12]}.mp4"
    shutil.copy2(candidates[0], target)
    info = probe_video(target)
    expected_duration = (
        next(c.duration for c in plan.cues if c.key == cue) if cue else plan.duration
    )
    if abs(info["duration"] - expected_duration) > 0.12:
        raise RuntimeError(f"Render timeline differs from plan for {cue}: {info}")
    pointer = folder / f"{filename}.json"
    temporary = folder / f"{filename}-{uuid.uuid4().hex}.json.tmp"
    temporary.write_text(
        json.dumps(
            {"file": target.name, "plan_sha256": plan_hash(plan), **info}, indent=2
        ),
        encoding="utf-8",
    )
    temporary.replace(pointer)
    return target


def make_review_pack(plan: VideoPlan, take: Path) -> Path:
    folder = output_dir(plan) / ("review-" + take.stem)
    folder.mkdir(exist_ok=True)
    for cue in plan.timeline():
        subprocess.run(
            [
                ffmpeg(),
                "-y",
                "-v",
                "error",
                "-ss",
                str(cue["start"]),
                "-t",
                str(cue["duration"]),
                "-i",
                str(take),
                "-ac",
                "1",
                "-ar",
                "16000",
                "-c:a",
                "pcm_s16le",
                str(folder / f"{cue['key']}.wav"),
            ],
            check=True,
        )
        (folder / f"{cue['key']}.txt").write_text(cue["narration"], encoding="utf-8")
    # Give a subtitle editor actual recorded media, not synthesized script audio.
    try:
        video = current_video(plan, "film")
    except FileNotFoundError:
        try:
            video = current_video(plan, "preview")
        except FileNotFoundError:
            video = None
    if video is not None:
        subprocess.run(
            [
                ffmpeg(),
                "-y",
                "-v",
                "error",
                "-i",
                str(video),
                "-i",
                str(take),
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
                "-c:v",
                "copy",
                "-c:a",
                "aac",
                "-b:a",
                "192k",
                "-t",
                str(plan.duration),
                "-movflags",
                "+faststart",
                str(folder / "review.mp4"),
            ],
            check=True,
        )
    return folder


def finish(
    plan: VideoPlan,
    video: Path,
    take: Path,
    captions: Path | None = None,
    allow_gaps=False,
    *,
    destination: Path | None = None,
    progress=print,
    encoder="auto",
    runner=None,
    on_progress=None,
    caption_source="supplied",
    timing_override=None,
) -> Path:
    from manimext.jobs import ProcessRunner
    from manimext.timing import take_duration, timing_hash, validate_timing
    from manimext.transcript import read_srt, review_transcript

    runner = runner or ProcessRunner()
    on_progress = on_progress or (lambda *_: None)
    on_progress(0, "Checking the saved take and 4K master")
    info = probe_video(video)
    if (info["width"], info["height"]) != (3840, 2160):
        raise ValueError(
            "Render --quality high first; delivery requires 3840 x 2160 (4K)"
        )
    if abs(info["duration"] - plan.duration) > 0.12:
        raise ValueError("Video does not match the current plan")
    manifest = json.loads(take.with_suffix(".json").read_text(encoding="utf-8"))
    if timing_override is not None:
        manifest["timing"] = timing_override
    if manifest["plan_sha256"] != plan_hash(plan):
        raise ValueError("The script changed after this take was recorded")
    if manifest["audio_sha256"] != file_hash(take):
        raise ValueError("Take audio changed after its recording manifest was saved")
    duration = take_duration(plan, manifest)
    if not allow_gaps and (
        manifest["coverage_seconds"] < duration * 0.99
        or manifest["largest_gap_seconds"] > 0.25
    ):
        raise ValueError(
            "This take has unrecorded sections. Retake them in the studio."
        )
    with wave.open(str(take), "rb") as audio:
        if audio.getnchannels() != 1 or audio.getsampwidth() != 2:
            raise ValueError("Expected mono PCM16 WAV from the narration studio")
        duration = audio.getnframes() / audio.getframerate()
        duration = take_duration(plan, manifest, duration)
    if captions:
        entries = read_srt(captions)
        if not entries or entries[-1]["end"] > duration + 0.1:
            raise ValueError("Caption timing lies outside this film")
    folder = destination or output_dir(plan)
    folder.mkdir(parents=True, exist_ok=True)
    if captions and caption_source != "script":
        review_transcript(plan, captions, take, folder / "transcript-review.json")
    # Measure first, then normalize with the measured values.
    command = [
        ffmpeg(),
        "-hide_banner",
        "-i",
        str(take),
        "-af",
        "loudnorm=I=-16:TP=-1.5:LRA=11:print_format=json",
        "-f",
        "null",
        "-",
    ]
    on_progress(0.01, "Measuring narration loudness")
    measurement = runner.run(command, capture_output=True, text=True, check=True)
    matches = re.findall(r'\{\s*"input_i".*?\}', measurement.stderr, flags=re.S)
    if not matches:
        raise ValueError("FFmpeg returned no loudness measurement")
    measured = json.loads(matches[-1])
    if not all(
        math.isfinite(float(measured[key]))
        for key in ("input_i", "input_tp", "input_lra", "input_thresh", "target_offset")
    ):
        raise ValueError("The take is silent or cannot be normalized")
    filter_value = (
        "loudnorm=I=-16:TP=-1.5:LRA=11:linear=true"
        f":measured_I={measured['input_i']}:measured_TP={measured['input_tp']}"
        f":measured_LRA={measured['input_lra']}"
        f":measured_thresh={measured['input_thresh']}"
        f":offset={measured['target_offset']}"
    )
    name = plan.output_stem
    target = folder / f"{name}.mp4"
    temporary = folder / f"{name}.pending.mp4"
    from manimext.camera import camera_clips

    camera = manifest.get("camera", {})
    clips = camera_clips(camera, take.parent, duration)
    # At most two video decoders are active, regardless of the number of retakes.
    encoder, encoding = video_encoding(encoder, runner=runner)
    progress(f"Video encoder: {encoder} (quality 18)", flush=True)
    with tempfile.TemporaryDirectory(prefix="encode-", dir=folder) as scratch:
        composed = _compose_camera_video(
            video,
            clips,
            camera,
            {**info, "source_duration": info["duration"], "duration": duration},
            Path(scratch),
            progress,
            encoding,
            timing=validate_timing(plan, manifest, duration)
            if manifest.get("timing", {}).get("mode") == "speech"
            else None,
            runner=runner,
            on_progress=lambda seconds: on_progress(
                0.03 + 0.85 * min(1, seconds / duration),
                f"Encoding 4K video ({seconds:.0f}s / {duration:.0f}s)",
            ),
        )
        command = [
            ffmpeg(),
            "-y",
            "-hide_banner",
            "-loglevel",
            "warning",
            "-i",
            str(composed),
            "-i",
            str(take),
        ]
        if captions:
            command.extend(["-i", str(captions)])
        command.extend(
            [
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
                "-af",
                filter_value,
                "-c:v",
                "copy",
                "-c:a",
                "aac",
                "-b:a",
                "192k",
                "-ar",
                "48000",
                "-metadata",
                f"title={plan.title}",
                "-metadata",
                f"artist={plan.author}",
                "-movflags",
                "+faststart",
                "-t",
                str(duration),
            ]
        )
        if captions:
            command.extend(
                ["-map", "2:0", "-c:s", "mov_text", "-metadata:s:s:0", "language=eng"]
            )
        command.append(str(temporary))
        progress("Normalizing narration and finishing MP4...", flush=True)
        runner.run(
            command,
            check=True,
            on_time=lambda seconds: on_progress(
                0.88 + 0.10 * min(1, seconds / duration),
                "Normalizing audio and adding captions",
            ),
        )
    finished = probe_video(temporary)
    if abs(finished["duration"] - duration) > 0.12:
        raise ValueError("Finished video duration does not match the plan")
    temporary.replace(target)
    if captions and captions.resolve() != (folder / f"{name}.en.srt").resolve():
        shutil.copy2(captions, folder / f"{name}.en.srt")
    (folder / "delivery.json").write_text(
        json.dumps(
            {
                "plan_sha256": plan_hash(plan),
                "timing_sha256": timing_hash(manifest),
                "take": str(take),
                "audio_sha256": file_hash(take),
                "captions_sha256": file_hash(captions) if captions else None,
                "source_video_sha256": file_hash(video),
                "caption_source": caption_source if captions else None,
                "captions_status": "Script SRT; estimated timings; review required"
                if captions and caption_source == "script"
                else "Supplied SRT; review required"
                if captions
                else "Pending actual transcription and review",
                "normalization": measured,
                "encoder": encoder,
                "video_sha256": file_hash(target),
                "camera": camera,
                "video": probe_video(target),
                "publication_status": "Local delivery; review before upload",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return target


def video_encoding(encoder="auto", *, runner=None):
    from manimext.jobs import ProcessRunner

    runner = runner or ProcessRunner()
    if encoder not in {"auto", "libx264", "h264_nvenc"}:
        raise ValueError("Unknown video encoder")
    if encoder != "libx264":
        probe = runner.run(
            [
                ffmpeg(),
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=s=1920x1080:r=30",
                "-frames:v",
                "1",
                "-c:v",
                "h264_nvenc",
                "-f",
                "null",
                "-",
            ],
            capture_output=True,
        )
        if probe.returncode == 0:
            return "h264_nvenc", [
                "-c:v",
                "h264_nvenc",
                "-preset",
                "p7",
                "-tune",
                "hq",
                "-rc",
                "vbr",
                "-cq",
                "18",
                "-b:v",
                "0",
                "-multipass",
                "fullres",
                "-spatial-aq",
                "1",
                "-aq-strength",
                "8",
                "-rc-lookahead",
                "32",
                "-bf",
                "2",
            ]
        if encoder == "h264_nvenc":
            raise ValueError("NVIDIA encoder unavailable; use auto or libx264")
    return "libx264", [
        "-c:v",
        "libx264",
        "-crf",
        "18",
        "-preset",
        "slow",
        "-threads",
        "4",
        "-x264-params",
        "open-gop=0",
    ]


def _compose_camera_video(
    video,
    clips,
    camera,
    info,
    scratch,
    progress,
    encoding,
    *,
    timing=None,
    runner=None,
    on_progress=None,
):
    from manimext.camera import camera_segments, overlay_filter
    from manimext.jobs import ProcessRunner

    runner = runner or ProcessRunner()
    on_progress = on_progress or (lambda *_: None)
    parts = []
    fps = info["fps"]
    camera_ranges = camera_segments(clips, info["duration"], fps)
    if timing:
        total = round(info["duration"] * fps)
        boundaries = {0, total}
        boundaries.update(round(part["start"] * fps) for part in camera_ranges)
        boundaries.update(round(part["start"] * fps) for part in timing)
        boundaries.update(round(part["end"] * fps) for part in timing)
        boundaries = sorted(value for value in boundaries if 0 <= value <= total)
        segments = []
        for first, last in zip(boundaries, boundaries[1:], strict=False):
            if first == last:
                continue
            start = first / fps
            camera_part = next(
                part
                for part in camera_ranges
                if part["start"] <= start + 0.001 < part["start"] + part["frames"] / fps
            )
            visual = next(
                part
                for part in timing
                if round(part["start"] * fps) <= first < round(part["end"] * fps)
            )
            rate = (visual["source_end"] - visual["source_start"]) / (
                visual["end"] - visual["start"]
            )
            source = min(
                visual["source_end"],
                visual["source_start"] + max(0, start - visual["start"]) * rate,
            )
            segments.append(
                {
                    "start": start,
                    "frames": last - first,
                    "clip": camera_part["clip"],
                    "source_start": source,
                    "source_end": visual["source_end"],
                    "rate": rate,
                }
            )
    else:
        segments = camera_ranges
    for index, segment in enumerate(segments):
        start, frames, clip = segment["start"], segment["frames"], segment["clip"]
        length = frames / fps
        source_duration = info.get("source_duration", info["duration"])
        source_start = min(
            segment.get("source_start", start), max(0, source_duration - 1 / fps)
        )
        rate = segment.get("rate", 1)
        motion = min(
            length * max(0, rate),
            max(0, segment.get("source_end", source_duration) - source_start),
        )
        base_filter = (
            f"trim=duration={max(1 / fps, motion):.9f},"
            f"setpts=(PTS-STARTPTS)/{max(0.01, rate):.9f},"
            f"tpad=stop_mode=clone:stop_duration={length:.9f}"
        )
        target = scratch / f"part-{index:04d}.mp4"
        command = [
            ffmpeg(),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-threads",
            "2",
            "-ss",
            f"{source_start:.9f}",
            "-i",
            str(video),
        ]
        if clip:
            offset = float(clip["source_in"]) + start - float(clip["media_start"])
            command.extend(
                [
                    "-threads",
                    "2",
                    "-ss",
                    f"{max(0, offset):.9f}",
                    "-i",
                    str(clip["path"]),
                ]
            )
            graph, mapping = overlay_filter(
                [{**clip, "media_start": 0, "media_end": length, "source_in": 0}],
                camera,
                info["width"],
                info["height"],
                input_offset=1,
            )
            graph = (
                "[0:v]"
                + base_filter
                + "[base];"
                + graph.replace("[0:v:0]", "[base]", 1)
            )
            command.extend(
                [
                    "-filter_complex_threads",
                    "2",
                    "-filter_complex",
                    graph,
                    "-map",
                    mapping,
                ]
            )
        else:
            command.extend(["-map", "0:v:0", "-vf", base_filter])
        command.extend(
            [
                "-an",
                "-r",
                str(fps),
                "-frames:v",
                str(frames),
                *encoding,
                "-profile:v",
                "high",
                "-pix_fmt",
                "yuv420p",
                "-video_track_timescale",
                "60000",
                str(target),
            ]
        )
        progress(
            f"Encoding section {index + 1}/{len(segments)} ({start:.1f}s)...",
            flush=True,
        )
        runner.run(
            command,
            check=True,
            on_time=lambda seconds, start=start, length=length: on_progress(
                start + min(seconds, length)
            ),
        )
        actual = probe_video(target)
        if abs(actual["duration"] - length) > 0.51 / fps:
            raise ValueError(f"Encoded section has an unexpected duration: {actual}")
        parts.append(target)
    listing = scratch / "concat.txt"
    listing.write_text(
        "\n".join("file '" + p.as_posix().replace("'", "'\\''") + "'" for p in parts),
        encoding="utf-8",
    )
    joined = scratch / "composed.mp4"
    runner.run(
        [
            ffmpeg(),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(listing),
            "-map",
            "0:v:0",
            "-c:v",
            "copy",
            "-an",
            str(joined),
        ],
        check=True,
    )
    return joined


def render_thumbnail(plan: VideoPlan, *, runner=None) -> Path:
    from manimext.jobs import ProcessRunner

    runner = runner or ProcessRunner()
    folder = export_plan(plan)
    runner.run(
        [
            sys.executable,
            "-m",
            "manim",
            "-s",
            "-qk",
            "--media_dir",
            str(folder / "manim"),
            "--output_file",
            "thumbnail",
            str(plan.root / plan.source_file),
            plan.thumbnail["scene"],
        ],
        cwd=plan.root,
        env=tool_environment(),
        check=True,
    )
    sources = list((folder / "manim" / "images").glob("**/thumbnail.png"))
    if len(sources) != 1:
        raise ValueError("Expected exactly one rendered thumbnail")
    target = folder / plan.artifacts["thumbnail_source"]
    shutil.copy2(sources[0], target)
    return target
