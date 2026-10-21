"""Validate and compose an actual camera photograph onto a 4K thumbnail."""

import io
import json
import math
import uuid
from pathlib import Path

from PIL import Image, ImageOps


def placement(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid thumbnail placement")
    result = {}
    for key in ("x", "y", "width"):
        number = value.get(key)
        if isinstance(number, bool) or not isinstance(number, (int, float)):
            raise ValueError("Thumbnail placement requires numeric coordinates")
        number = float(number)
        if not math.isfinite(number):
            raise ValueError("Invalid thumbnail placement")
        result[key] = number
    x, y, width = result["x"], result["y"], result["width"]
    if width < 0.08 or width > 1 or x < 0 or y < 0:
        raise ValueError("Thumbnail layer is outside the image")
    if x + width > 1.000001 or y + width > 1.000001:
        raise ValueError("Thumbnail layer is outside the image")
    if not isinstance(value.get("mirror", False), bool):
        raise ValueError("Mirror must be true or false")
    result["mirror"] = value.get("mirror", False)
    return result


def camera_png(data):
    with Image.open(io.BytesIO(data)) as photo:
        if photo.format != "PNG":
            raise ValueError("Expected a PNG camera capture")
        width, height = photo.size
        if not 16 <= width <= 4096 or not 9 <= height <= 2160:
            raise ValueError("Invalid camera capture dimensions")
        if abs(width / height - 16 / 9) > 0.01:
            raise ValueError("Camera capture must have a 16:9 aspect ratio")
        photo.load()
        return photo.convert("RGBA")


def compose_thumbnail(folder: Path, data: bytes, geometry: dict) -> dict:
    geometry = placement(geometry)
    photo = camera_png(data)
    base_path = folder / "thumbnail-base.png"
    with Image.open(base_path) as original:
        base = original.convert("RGBA")
    if base.size != (3840, 2160):
        raise ValueError("Thumbnail base must be 3840 x 2160")
    width = round(base.width * geometry["width"])
    height = round(base.height * geometry["width"])
    portrait = ImageOps.mirror(photo) if geometry["mirror"] else photo
    portrait = portrait.resize((width, height), Image.Resampling.LANCZOS)
    base.alpha_composite(
        portrait,
        (round(base.width * geometry["x"]), round(base.height * geometry["y"])),
    )
    temporary = folder / f"thumbnail-{uuid.uuid4().hex}.pending.png"
    base.convert("RGB").save(temporary, optimize=True)
    temporary.replace(folder / "thumbnail.png")
    photo.save(temporary, optimize=True)
    temporary.replace(folder / "portrait.png")
    layout = folder / "thumbnail-layout.pending.json"
    layout.write_text(json.dumps(geometry, indent=2), encoding="utf-8")
    layout.replace(folder / "thumbnail-layout.json")
    return {
        "placement": geometry,
        "width": 3840,
        "height": 2160,
        "bytes": (folder / "thumbnail.png").stat().st_size,
    }
