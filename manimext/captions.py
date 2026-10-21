"""Script-timed subtitles use the same linear word pace as the teleprompter."""

from pathlib import Path

from manimext.plan import VideoPlan


def timestamp(seconds):
    value = round(seconds * 1000)
    hours, value = divmod(value, 3_600_000)
    minutes, value = divmod(value, 60_000)
    secs, millis = divmod(value, 1000)
    return f"{hours:02}:{minutes:02}:{secs:02},{millis:03}"


def script_srt(plan: VideoPlan, destination: Path, *, cues=None) -> Path:
    blocks = []
    for cue in cues or plan.timeline():
        words = cue["narration"].split()
        first = 0
        while first < len(words):
            lines, line, stop = [], [], first
            while stop < len(words):
                candidate = " ".join([*line, words[stop]])
                if len(candidate) > 42 and line:
                    lines.append(" ".join(line))
                    line = []
                    if len(lines) == 2:
                        break
                line.append(words[stop])
                stop += 1
                if stop - first >= 14:
                    break
            if line:
                lines.append(" ".join(line))
            start = cue["start"] + cue["duration"] * first / len(words)
            end = cue["start"] + cue["duration"] * stop / len(words)
            blocks.append(
                f"{len(blocks) + 1}\n{timestamp(start)} --> {timestamp(end)}\n"
                + "\n".join(lines)
            )
            first = stop
    destination.write_text("\n\n".join(blocks) + "\n", encoding="utf-8")
    return destination
