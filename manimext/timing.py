"""Validate an audio-clock take and its reusable animation-template segments."""

import hashlib
import json
import math

MAX_TAKE_SECONDS = 4 * 3600

GRACE_SECONDS = 1.0


def speech_beats(plan):
    """Resolve authored phrase triggers to script word offsets."""

    import re

    result = []

    first = 0

    authored = plan.visuals.get("speech_beats", {})

    for cue in plan.timeline():
        tokens = cue["narration"].split()

        normalized = [re.sub(r"[^a-z0-9]", "", word.lower()) for word in tokens]

        safe_end = cue["duration"] - min(0.4, cue["duration"] / 4)
        rows = [
            ("", 0, min(2.3, safe_end)),
            *authored.get(cue["key"], []),
        ]

        for index, row in enumerate(rows):
            phrase, start, end = row[:3]

            offset = row[3] if len(row) > 3 else 0

            wanted = [re.sub(r"[^a-z0-9]", "", word.lower()) for word in phrase.split()]

            position = 0

            if wanted:
                matches = [
                    at
                    for at in range(len(normalized) - len(wanted) + 1)
                    if normalized[at : at + len(wanted)] == wanted
                ]

                if not matches:
                    raise ValueError(
                        f"Speech trigger not present in {cue['key']}: {phrase}"
                    )

                position = matches[0] + offset

            if not 0 <= start < end <= safe_end + 0.01:
                raise ValueError(f"Invalid template range in {cue['key']}")

            result.append(
                {
                    "key": cue["key"] + ":" + str(index),
                    "cue": cue["key"],
                    "word": first + position,
                    "phrase": phrase,
                    "source_start": cue["start"] + start,
                    "source_end": cue["start"] + end,
                }
            )

        first += len(tokens)

    return sorted(result, key=lambda beat: beat["word"])


def _speech_tokens(items):
    """Canonical terms retain original word positions; review text stays untouched."""

    import re
    from bisect import bisect_right

    text = " ".join(items).lower().replace("’", "'")

    starts = []

    position = 0

    for item in items:
        starts.append(position)

        position += len(item) + 1

    pattern = (
        r"\b(?:exclusive[ -]+or|(?:ex|x)[ -]+or|(?:c|see)[ -]+sharp|"
        r"base[ -]+sixty[ -]+four|lean[ -]+(?:four|4))\b|c#|[a-z0-9]+(?:'[a-z]+)?"
    )

    digits = dict(
        zip(
            "zero one two three four five six seven eight nine".split(),
            "0123456789",
            strict=True,
        )
    )

    result = []

    for match in re.finditer(pattern, text):
        token = match[0]

        token = re.sub(r"^(?:exclusive|ex|x)[ -]+or$", "xor", token)

        token = re.sub(r"^(?:(?:c|see)[ -]+sharp|c#)$", "csharp", token)

        token = re.sub(r"^base[ -]+sixty[ -]+four$", "base64", token)

        token = re.sub(r"^lean[ -]+(?:four|4)$", "lean4", token)

        token = digits.get(token, token)

        pieces = list(token) if re.fullmatch(r"[01]{3,}", token) else [token]

        result.extend(
            (piece, bisect_right(starts, match.start()) - 1) for piece in pieces
        )

    return result


def refine_timing(plan, manifest, chunks):
    """Use independent ASR word times to replace live recognition-delivery latency."""

    from difflib import SequenceMatcher

    timing = dict(manifest.get("timing", {}))

    if timing.get("mode") != "speech":
        return manifest

    expected_items = " ".join(cue.narration for cue in plan.cues).split()

    expected_pairs = _speech_tokens(expected_items)

    expected = [token for token, _ in expected_pairs]

    owners = [owner for _, owner in expected_pairs]

    recognized = [word for chunk in chunks for word in chunk.get("words", [])]

    heard_pairs = _speech_tokens([word["text"] for word in recognized])

    heard = [token for token, _ in heard_pairs]

    starts = [recognized[owner]["start"] for _, owner in heard_pairs]

    if not heard:
        timing["alignment"] = (
            "Live markers retained: provider returned no word timestamps"
        )

        return {**manifest, "timing": timing}

    matcher = SequenceMatcher(a=expected, b=heard, autojunk=False)

    matched = {}

    count = 0

    for block in matcher.get_matching_blocks():
        count += block.size

        for offset in range(block.size):
            matched.setdefault(owners[block.a + offset], starts[block.b + offset])

    if count / max(1, min(len(expected), len(heard))) < 0.75:
        timing["alignment"] = "Live markers retained: transcript needs listening review"

        return {**manifest, "timing": timing}

    beats = {beat["key"]: beat for beat in speech_beats(plan)}

    live = {event["key"]: event for event in timing.get("events", [])}

    events = []

    previous = 0

    for beat in beats.values():
        word = beat["word"]

        candidates = [
            matched[index] for index in range(word, word + 4) if index in matched
        ]

        original = live.get(beat["key"])

        if not candidates and not original:
            continue

        at = min(candidates) if candidates else original["time"]

        at = max(previous, min(manifest["duration"] - 0.01, at - 0.08))

        events.append({"key": beat["key"], "word": word, "time": at})

        previous = at

    if not events:
        return manifest

    events[0]["time"] = 0

    segments = []

    cue_times = {}

    for index, event in enumerate(events):
        beat = beats[event["key"]]

        start = event["time"]

        end = (
            events[index + 1]["time"]
            if index + 1 < len(events)
            else manifest["duration"]
        )

        if end - start < 0.001:
            continue

        cue_times.setdefault(beat["cue"], start)

        movement = min(end - start, beat["source_end"] - beat["source_start"])

        if movement > 0.001:
            segments.append(
                {
                    "start": start,
                    "end": start + movement,
                    "source_start": beat["source_start"],
                    "source_end": beat["source_end"],
                }
            )

        if end - start - movement > 0.001:
            segments.append(
                {
                    "start": start + movement,
                    "end": end,
                    "source_start": beat["source_end"],
                    "source_end": beat["source_end"],
                }
            )

    timing.update(
        segments=segments,
        events=events,
        cue_times=cue_times,
        alignment="Whisper word timestamps; visual lead 80 ms; narration unchanged",
    )

    result = {**manifest, "timing": timing}

    validate_timing(plan, result, manifest["duration"])

    return result


def finite(value):

    if isinstance(value, bool):
        raise ValueError("Invalid timing value")

    value = float(value)

    if not math.isfinite(value):
        raise ValueError("Timing values must be finite")

    return value


def take_duration(plan, manifest, actual=None):

    duration = finite(
        manifest.get("duration", plan.duration) if actual is None else actual
    )

    if not 0 < duration <= MAX_TAKE_SECONDS:
        raise ValueError("Take duration must be between zero and four hours")

    natural = manifest.get("timing", {}).get("mode") == "speech"

    if natural:
        validate_timing(plan, manifest, duration)

    elif not plan.duration - 0.12 <= duration <= plan.duration + GRACE_SECONDS + 0.12:
        raise ValueError(
            "Expected the planned timeline, with at most one second of grace"
        )

    if (
        actual is not None
        and abs(finite(manifest.get("duration", actual)) - actual) > 0.12
    ):
        raise ValueError("Session duration does not match its WAV")

    return duration


def validate_timing(plan, manifest, duration):

    timing = manifest.get("timing")

    if not isinstance(timing, dict) or timing.get("mode") != "speech":
        raise ValueError("Expected speech timing")

    if abs(finite(timing.get("source_duration")) - plan.duration) > 0.12:
        raise ValueError("Timing refers to another animation template")

    segments = timing.get("segments")

    if not isinstance(segments, list) or not 0 < len(segments) <= 10000:
        raise ValueError("Missing or excessive visual timing segments")

    previous = 0

    cleaned = []

    for item in segments:
        values = {
            key: finite(item[key])
            for key in ("start", "end", "source_start", "source_end")
        }

        start, end, left, right = (
            values[key] for key in ("start", "end", "source_start", "source_end")
        )

        if (
            abs(start - previous) > 0.12
            or not 0 <= start < end <= duration + 0.12
            or not 0 <= left <= right <= plan.duration + 0.01
        ):
            raise ValueError(
                "Visual timings must cover the audio and stay inside the template"
            )

        values["start"] = previous

        values["end"] = min(duration, end)

        cleaned.append(values)

        previous = values["end"]

    if abs(previous - duration) > 0.12:
        raise ValueError("Visual timings do not cover the full recording")

    cleaned[-1]["end"] = duration

    return cleaned


def timing_hash(manifest):

    return (
        hashlib.sha256(
            json.dumps(manifest["timing"], sort_keys=True).encode()
        ).hexdigest()
        if manifest.get("timing")
        else None
    )


def timed_cues(plan, manifest):

    if manifest.get("timing", {}).get("mode") != "speech":
        return plan.timeline()

    markers = manifest["timing"].get("cue_times", {})

    result = []

    previous = 0

    duration = finite(manifest["duration"])

    for cue in plan.timeline():
        if cue["key"] not in markers:
            continue

        start = finite(markers[cue["key"]])

        if not previous <= start < duration:
            raise ValueError("Invalid spoken chapter timestamps")

        result.append({**cue, "start": start})

        previous = start

    if not result:
        raise ValueError("Speech take has no chapter markers")

    result[0]["start"] = 0

    for index, cue in enumerate(result):
        cue["end"] = result[index + 1]["start"] if index + 1 < len(result) else duration

        cue["duration"] = cue["end"] - cue["start"]

    return result
