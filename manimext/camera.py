"""Validate recorded camera placements and build a synchronized overlay."""

import math
import re
from pathlib import Path


def camera_matte(value: dict | None) -> dict:
    """A per-clip matte; legacy RGB recordings stay opaque."""
    if not value or value.get("type") == "opaque":
        return {"type": "opaque"}
    if value.get("type") != "chroma_key":
        raise ValueError("Unknown camera background mode")
    color = value.get("color", "").lower()
    if color not in {"#00ff00", "#0000ff"}:
        raise ValueError("Camera replacement background must be green or blue")
    result = {"type": "chroma_key", "color": color}
    for key, default, low, high in (
        ("similarity", 0.12, 0.01, 0.5),
        ("blend", 0.08, 0, 0.5),
        ("spill", 0.5, 0, 1),
    ):
        number = float(value.get(key, default))
        if not math.isfinite(number) or not low <= number <= high:
            raise ValueError(f"Invalid camera {key}")
        result[key] = number
    return result


def matte_filter(value: dict | None) -> str:
    """Key before resizing so RGB interpolation cannot add a colored halo."""
    matte = camera_matte(value)
    if matte["type"] == "opaque":
        return ""
    blue = matte["color"] == "#0000ff"
    return (
        f"format=rgba,colorkey=0x{matte['color'][1:]}:"
        f"{matte['similarity']:.6f}:{matte['blend']:.6f},"
        f"despill=type={'blue' if blue else 'green'}:mix=0.5:expand=0:"
        f"red=0:green={0 if blue else -matte['spill']:.6f}:"
        f"blue={-matte['spill'] if blue else 0:.6f}:brightness=0:alpha=0,"
    )


def camera_clips(camera: dict, folder: Path, duration: float) -> list[dict]:
    from manimext.production import file_hash

    if not camera.get("enabled"):
        return []
    corner = camera.get("corner", "bottom-right")
    if corner not in {"bottom-right", "bottom-left", "top-right", "top-left"}:
        raise ValueError("Unknown webcam corner")
    fraction = float(camera.get("width_fraction", 0.2))
    margin = int(camera.get("margin_px", 24))
    if not 0.1 <= fraction <= 0.35 or not 0 <= margin <= 100:
        raise ValueError("Invalid webcam size or margin")
    camera_matte(camera.get("matte"))
    result = []
    for clip in camera.get("clips", []):
        name = clip["file"]
        if not re.fullmatch(r"camera-[a-f0-9]{32}\.webm", name):
            raise ValueError("Invalid camera filename")
        start, end, offset = (
            float(clip["media_start"]),
            float(clip["media_end"]),
            float(clip.get("source_in", 0)),
        )
        if not all(math.isfinite(v) for v in (start, end, offset)):
            raise ValueError("Invalid camera timing")
        if not 0 <= start < end <= duration + 0.12 or offset < 0:
            raise ValueError("Camera timing is outside the film")
        path = folder / name
        if not path.is_file() or file_hash(path) != clip["sha256"]:
            raise ValueError(f"Camera clip missing or changed: {name}")
        result.append(
            {
                **clip,
                "path": path,
                "source_in": offset,
                "matte": camera_matte(clip.get("matte")),
            }
        )
    return result


def overlay_filter(
    clips: list[dict], camera: dict, frame_width=3840, frame_height=2160, input_offset=3
) -> tuple[str, str]:
    """Animation is input zero; camera inputs start at input_offset."""
    if not clips:
        return "", "0:v:0"
    width = round(frame_width * float(camera.get("width_fraction", 0.2)) / 2) * 2
    height = round(width * 9 / 16 / 2) * 2
    margin = round(int(camera.get("margin_px", 24)) * frame_width / 1920)
    corner = camera.get("corner", "bottom-right")
    x = str(margin) if corner.endswith("left") else f"W-w-{margin}"
    y = str(margin) if corner.startswith("top") else f"H-h-{margin}"
    filters = []
    previous = "0:v:0"
    for index, clip in enumerate(clips):
        start = float(clip["media_start"])
        length = float(clip["media_end"]) - start
        offset = float(clip["source_in"])
        camera_label, output = f"cam{index}", f"view{index}"
        matte = camera_matte(clip.get("matte"))
        background = matte_filter(matte)
        border = "" if background else ",drawbox=x=0:y=0:w=iw:h=ih:color=0x55d6be:t=2"
        filters.append(
            f"[{index + input_offset}:v:0]trim=start={offset:.6f}:"
            f"duration={length:.6f},"
            "setpts=PTS-STARTPTS,fps=30,"
            f"{background}scale={width}:{height}:force_original_aspect_ratio=increase,"
            f"crop={width}:{height},setsar=1,"
            f"tpad=stop_mode=clone:stop_duration={length:.6f},"
            f"trim=duration={length:.6f},"
            f"setpts=PTS-STARTPTS+{start:.6f}/TB{border}"
            f"[{camera_label}]"
        )
        filters.append(
            f"[{previous}][{camera_label}]overlay=x={x}:y={y}:"
            f"enable='gte(t,{start:.6f})*lt(t,{start + length:.6f})':"
            f"eof_action=pass:repeatlast=0:format=auto[{output}]"
        )
        previous = output
    return ";".join(filters), f"[{previous}]"


def camera_segments(clips: list[dict], duration: float, fps: float) -> list[dict]:
    """Frame-aligned intervals; the latest retake wins, including its source offset."""
    total = round(duration * fps)
    placements = [
        (
            min(total, math.ceil(float(c["media_start"]) * fps - 1e-7)),
            min(total, math.ceil(float(c["media_end"]) * fps - 1e-7)),
            c,
        )
        for c in clips
    ]
    cuts = sorted(
        {0, total, *(p for start, end, _ in placements for p in (start, end))}
    )
    segments = []
    for first, last in zip(cuts, cuts[1:], strict=False):
        chosen = next(
            (c for start, end, c in reversed(placements) if start <= first < end), None
        )
        if segments and segments[-1]["clip"] is chosen:
            segments[-1]["frames"] += last - first
        else:
            segments.append(
                {"start": first / fps, "frames": last - first, "clip": chosen}
            )
    return segments
