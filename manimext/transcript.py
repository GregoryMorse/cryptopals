"""Import a real transcript and flag script differences for listening review."""

import json
import re
from difflib import SequenceMatcher
from pathlib import Path

from manimext.plan import VideoPlan
from manimext.production import file_hash, plan_hash

TIMESTAMP = re.compile(r"(\d{2}):(\d{2}):(\d{2})[,.](\d{3})")


def seconds(value: str) -> float:
    match = TIMESTAMP.fullmatch(value.strip())
    if not match:
        raise ValueError(f"Invalid subtitle timestamp: {value}")
    hours, minutes, secs, millis = map(int, match.groups())
    if minutes >= 60 or secs >= 60:
        raise ValueError(f"Invalid subtitle timestamp: {value}")
    return hours * 3600 + minutes * 60 + secs + millis / 1000


def read_srt(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").strip()
    entries = []
    previous = -1.0
    for block in re.split(r"\n\s*\n", text):
        lines = block.splitlines()
        if len(lines) < 3 or not lines[0].strip().isdigit() or "-->" not in lines[1]:
            raise ValueError("Expected an actual SRT transcript with timing")
        left, right = lines[1].split("-->", 1)
        start, end = seconds(left), seconds(right)
        if start < previous or end <= start:
            raise ValueError("Subtitle times must increase and end after they start")
        body = " ".join(lines[2:]).strip()
        if not body:
            raise ValueError("Empty subtitle")
        entries.append({"start": start, "end": end, "text": body})
        previous = start
    return entries


def words(text: str) -> list[str]:
    return re.findall(
        r"[a-z0-9]+(?:'[a-z]+)?",
        text.lower().replace("\u2019", "\u0027").replace("â€™", "'"),
    )


def compare(reference: str, actual: str) -> list[dict]:
    wanted, heard = words(reference), words(actual)
    matcher = SequenceMatcher(a=wanted, b=heard, autojunk=False)
    return [
        {
            "kind": kind,
            "script": " ".join(wanted[i:j]),
            "transcript": " ".join(heard[k:stop]),
        }
        for kind, i, j, k, stop in matcher.get_opcodes()
        if kind != "equal"
    ]


def review_transcript(
    plan: VideoPlan, transcript: Path, take: Path, destination: Path
) -> dict:
    timed = transcript.suffix.lower() == ".srt"
    entries = read_srt(transcript) if timed else []
    actual = (
        " ".join(e["text"] for e in entries)
        if timed
        else transcript.read_text(encoding="utf-8-sig")
    )
    if not actual.strip():
        raise ValueError("Transcript is empty")
    reference = " ".join(cue.narration for cue in plan.cues)
    report = {
        "plan_sha256": plan_hash(plan),
        "audio_sha256": file_hash(take),
        "transcript_sha256": file_hash(transcript),
        "timed": timed,
        "status": "Needs listening review; text matching cannot assess pronunciation",
        "differences": compare(reference, actual),
        "pronunciation_guide": plan.pronunciation,
        "cues": [],
    }
    if timed:
        for cue in plan.timeline():
            heard = " ".join(
                e["text"]
                for e in entries
                if cue["start"] <= (e["start"] + e["end"]) / 2 < cue["end"]
            )
            report["cues"].append(
                {
                    "key": cue["key"],
                    "start": cue["start"],
                    "end": cue["end"],
                    "transcript": heard,
                    "differences": compare(cue["narration"], heard),
                }
            )
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return report
