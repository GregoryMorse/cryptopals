"""One local delivery folder, including media and copy-ready YouTube fields."""

import html
import json
import shutil
from pathlib import Path

from manimext.plan import VideoPlan
from manimext.production import (
    current_video,
    file_hash,
    finish,
    output_dir,
    plan_hash,
    render_thumbnail,
)


def latest_take(plan: VideoPlan) -> Path:
    folder = output_dir(plan) / "takes"
    for manifest in sorted(folder.glob("*.json"), key=lambda p: p.name, reverse=True):
        take = manifest.with_suffix(".wav")
        if take.is_file():
            data = json.loads(manifest.read_text(encoding="utf-8"))
            if data.get("plan_sha256") == plan_hash(plan):
                return take
    raise FileNotFoundError("Save WAV + session in the studio first")


def upload_fields(plan: VideoPlan, manifest=None) -> dict:
    fields = {
        "title": plan.title,
        "description": plan.youtube_description(),
        "tags": ", ".join(plan.tags),
        "pinned_comment": plan.publication["pinned_comment"],
        "playlist": plan.publication["playlist"],
        "category": plan.publication["category"],
        "language": plan.publication["language"],
        "audience": "No, it is not made for kids"
        if not plan.publication["made_for_kids"]
        else "Yes, it is made for kids",
        "license": plan.publication["license"],
        "visibility": plan.publication["visibility"],
        "end_screen": plan.publication["end_screen"],
        "cards": plan.publication["cards"],
    }
    if manifest and manifest.get("timing", {}).get("mode") == "speech":
        from manimext.timing import timed_cues

        description = plan.youtube_description()
        prefix = description.rsplit("\n\nChapters\n", 1)[0]
        fields["description"] = (
            prefix
            + "\n\nChapters\n"
            + "\n".join(
                f"{int(cue['start']) // 60:02d}:{int(cue['start']) % 60:02d} "
                f"{cue['title']}"
                for cue in timed_cues(plan, manifest)
            )
        )
    if len(fields["title"]) > 100 or len(fields["description"]) > 5000:
        raise ValueError("YouTube title or description exceeds its character limit")
    if (
        "<" in fields["title"] + fields["description"]
        or ">" in fields["title"] + fields["description"]
    ):
        raise ValueError("YouTube title and description cannot contain angle brackets")
    if len(fields["tags"]) > 500:
        raise ValueError("YouTube tags exceed the 500-character limit")
    return fields


def write_upload_page(
    plan: VideoPlan, folder: Path, video_name: str, captions=False, *, manifest=None
):
    fields = upload_fields(plan, manifest)
    for key in ("title", "description", "tags", "pinned_comment"):
        (folder / f"{key}.txt").write_text(fields[key], encoding="utf-8")
    (folder / "upload-fields.json").write_text(
        json.dumps(fields, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (folder / "metadata.json").write_text(
        json.dumps(
            {
                **plan.metadata(),
                **(
                    {"narration_duration": manifest.get("duration", plan.duration)}
                    if manifest
                    else {}
                ),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    cards = []
    for key, label in (
        ("title", "Title"),
        ("description", "Description and chapters"),
        ("tags", "Tags"),
        ("pinned_comment", "Pinned comment"),
    ):
        value = html.escape(fields[key])
        rows = 12 if key == "description" else 2
        cards.append(
            f'<section><div class="heading"><h2>{label}</h2>'
            f'<button data-copy="{key}">Copy</button></div>'
            f'<textarea id="{key}" rows="{rows}" readonly>{value}</textarea></section>'
        )
    settings = "".join(
        f"<tr><th>{html.escape(label)}</th><td>{html.escape(str(fields[key]))}</td></tr>"
        for key, label in (
            ("playlist", "Playlist"),
            ("category", "Category"),
            ("language", "Video language"),
            ("audience", "Audience"),
            ("license", "License"),
            ("visibility", "Initial visibility"),
        )
    )
    caption_status = (
        f'<a href="{Path(video_name).stem}.en.srt">English captions</a>: '
        "script-derived; "
        "estimated timings. Listen and review against your recording before publishing."
        if captions == "script"
        else f'<a href="{Path(video_name).stem}.en.srt">English captions</a>: '
        "supplied SRT; "
        "review its words and timings."
        if captions
        else "Captions are pending. Transcribe the recorded audio, "
        "correct the SRT by listening, "
        "then upload it in YouTube Studio. The planned script is not a transcript."
    )
    page = Path(__file__).with_name("upload.html").read_text(encoding="utf-8")
    page = page.replace("VIDEO", html.escape(video_name, quote=True))
    page = page.replace("CAPTION_STATUS", caption_status).replace(
        "CARDS", "\n".join(cards)
    )
    page = page.replace("SETTINGS", settings).replace(
        "END_SCREEN", html.escape(fields["end_screen"])
    )
    (folder / "UPLOAD.html").write_text(page, encoding="utf-8")


def deliver(
    plan: VideoPlan,
    take: Path | None = None,
    captions: Path | None = None,
    video: Path | None = None,
    allow_gaps=False,
    encoder="auto",
) -> Path:
    take = (take or latest_take(plan)).resolve()
    video = (video or current_video(plan, "film")).resolve()
    captions = captions.resolve() if captions else None
    manifest = json.loads(take.with_suffix(".json").read_text(encoding="utf-8"))
    upload_fields(plan, manifest)
    # Preserve each take's delivery; captioned and uncaptioned versions are separate.
    suffix = "-captions-" + file_hash(captions)[:8] if captions else ""
    folder = output_dir(plan) / "deliveries" / (take.stem + suffix)
    folder.mkdir(parents=True, exist_ok=True)
    caption_source = "supplied" if captions else "script"
    if captions is None:
        from manimext.captions import script_srt
        from manimext.timing import timed_cues

        captions = script_srt(
            plan, folder / plan.artifacts["captions"], cues=timed_cues(plan, manifest)
        )
    result = finish(
        plan,
        video,
        take,
        captions,
        allow_gaps,
        destination=folder,
        encoder=encoder,
        caption_source=caption_source,
    )
    thumbnail = render_thumbnail(plan)
    shutil.copy2(thumbnail, folder / "thumbnail.png")
    write_upload_page(plan, folder, result.name, caption_source, manifest=manifest)
    print("YouTube package:", folder, flush=True)
    print("Open:", folder / "UPLOAD.html", flush=True)
    return folder
