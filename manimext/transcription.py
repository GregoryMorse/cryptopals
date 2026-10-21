"""Hosted transcription jobs and independent, chapter-by-chapter listening review."""

import hashlib
import json
import math
import queue
import tempfile
import textwrap
import threading
import time
import wave
from pathlib import Path

from manimext.captions import timestamp
from manimext.cleanup import recording_guard
from manimext.credentials import CredentialStore
from manimext.jobs import ExportCancelled, ProcessRunner
from manimext.openrouter import MODEL, OpenRouter, normalize
from manimext.production import ffmpeg, file_hash, plan_hash
from manimext.timing import take_duration, timed_cues
from manimext.transcript import compare, words

FILES = {
    "transcript.txt": "text/plain; charset=utf-8",
    "transcript.json": "application/json",
    "recognized.en.srt": "application/x-subrip; charset=utf-8",
    "transcript-review.json": "application/json",
}
PROFILE = "openrouter-stt-flac-16k-context-v2"
CHUNK_SECONDS = 90


def write_json(path, data):
    pending = path.with_suffix(path.suffix + ".pending")
    try:
        pending.write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def chunk_ranges(plan, cues=None):
    result = []
    for cue in cues or plan.timeline():
        count = max(1, math.ceil((cue["end"] - cue["start"]) / CHUNK_SECONDS))
        for index in range(count):
            # Equal subdivisions keep the last chunk from being a tiny fragment.
            left = cue["start"] + (cue["end"] - cue["start"]) * index / count
            right = cue["start"] + (cue["end"] - cue["start"]) * (index + 1) / count
            result.append({"cue": cue["key"], "start": left, "end": right})
    return result


def caption_blocks(chunks):
    """Provider word timing when consistent; otherwise estimate inside segments."""
    blocks = []
    for chunk in chunks:
        matched_words = chunk["words"] and words(
            " ".join(item["text"] for item in chunk["words"])
        ) == words(chunk["text"])
        if matched_words:
            items = chunk["words"]
        else:
            segments = chunk["segments"]
            if not segments or words(
                " ".join(item["text"] for item in segments)
            ) != words(chunk["text"]):
                segments = [chunk]
            items = []
            for segment in segments:
                tokens = segment["text"].split()
                for index, token in enumerate(tokens):
                    items.append(
                        {
                            "start": segment["start"]
                            + (segment["end"] - segment["start"]) * index / len(tokens),
                            "end": segment["start"]
                            + (segment["end"] - segment["start"])
                            * (index + 1)
                            / len(tokens),
                            "text": token,
                        }
                    )
        group = []

        def flush(group=group):
            if not group:
                return
            text = " ".join(item["text"] for item in group)
            lines = textwrap.wrap(text, width=42)
            # Extremely long identifiers still fit two subtitle lines.
            for offset in range(0, len(lines), 2):
                fraction = offset / len(lines)
                stop = min(1, (offset + 2) / len(lines))
                start = group[0]["start"]
                duration = group[-1]["end"] - start
                blocks.append(
                    {
                        "start": start + duration * fraction,
                        "end": start + duration * stop,
                        "text": "\n".join(lines[offset : offset + 2]),
                    }
                )
            group.clear()

        for item in items:
            proposed = " ".join(part["text"] for part in [*group, item])
            if group and (
                len(textwrap.wrap(proposed, width=42)) > 2
                or len(group) >= 14
                or item["end"] - group[0]["start"] > 7
            ):
                flush()
            group.append(item)
        flush()
    # Clamp provider overlaps; an SRT needs increasing intervals.
    previous = 0.0
    result = []
    for block in sorted(blocks, key=lambda item: item["start"]):
        block["start"] = max(previous, block["start"])
        if block["end"] - block["start"] >= 0.001:
            result.append(block)
            previous = block["end"]
    return result


def write_results(plan, take, folder, chunks, quote, manifest):
    actual = " ".join(chunk["text"] for chunk in chunks if chunk["text"])
    transcript = {
        "model": MODEL,
        "plan_sha256": plan_hash(plan),
        "audio_sha256": file_hash(take),
        "profile": PROFILE,
        "quote": quote,
        "reported_cost_usd": sum(chunk["cost_usd"] or 0 for chunk in chunks),
        "cost_complete": all(chunk["cost_usd"] is not None for chunk in chunks),
        "chunks": chunks,
        "text": actual,
    }
    (folder / "transcript.txt").write_text(actual + "\n", encoding="utf-8")
    write_json(folder / "transcript.json", transcript)
    blocks = caption_blocks(chunks)
    (folder / "recognized.en.srt").write_text(
        "\n\n".join(
            f"{index}\n{timestamp(block['start'])} --> "
            f"{timestamp(block['end'])}\n{block['text']}"
            for index, block in enumerate(blocks, 1)
        )
        + "\n",
        encoding="utf-8",
    )
    report = {
        "model": MODEL,
        "plan_sha256": transcript["plan_sha256"],
        "audio_sha256": transcript["audio_sha256"],
        "transcript_sha256": file_hash(folder / "transcript.txt"),
        "status": "Listen to differences; recognition does not certify pronunciation.",
        "timing_note": "Provider timestamps when available; other timings are "
        "estimated inside audio chunks or segments.",
        "reported_cost_usd": transcript["reported_cost_usd"],
        "cost_complete": transcript["cost_complete"],
        "pronunciation_guide": plan.pronunciation,
        "coverage_seconds": manifest.get("coverage_seconds"),
        "largest_gap_seconds": manifest.get("largest_gap_seconds"),
        "differences": compare(" ".join(cue.narration for cue in plan.cues), actual),
        "cues": [],
    }
    for cue in timed_cues(plan, manifest):
        heard = " ".join(
            chunk["text"] for chunk in chunks if chunk["cue"] == cue["key"]
        )
        report["cues"].append(
            {
                "key": cue["key"],
                "title": cue["title"],
                "start": cue["start"],
                "end": cue["end"],
                "script": cue["narration"],
                "transcript": heard,
                "differences": compare(cue["narration"], heard),
            }
        )
    report["flagged_cues"] = sum(bool(cue["differences"]) for cue in report["cues"])
    write_json(folder / "transcript-review.json", report)
    return report


class TranscriptionJob:
    def __init__(self, name):
        self.name = name
        self.cancelled = threading.Event()
        self.condition = threading.Condition()
        self.state = {
            "status": "idle",
            "percent": 0,
            "version": 0,
            "message": "Ready for independent speech recognition",
            "reported_cost_usd": 0,
            "cost_complete": True,
        }

    def update(self, **values):
        with self.condition:
            self.state.update(values)
            self.state["version"] += 1
            self.condition.notify_all()
            return dict(self.state)

    def snapshot(self, version=None):
        with self.condition:
            if version == self.state["version"]:
                self.condition.wait(timeout=10)
            return dict(self.state)


class TranscriptionJobs:
    def __init__(
        self,
        plan,
        folder,
        take_resolver,
        client=None,
        credentials=None,
        *,
        recording_lock=None,
    ):
        self.recording_lock = recording_lock or threading.RLock()
        self.on_complete = lambda: None
        self.plan, self.folder, self.take = plan, folder, take_resolver
        self.client = client or OpenRouter()
        self.credentials = credentials or CredentialStore(plan.root)
        self.jobs = {}
        self.lock = threading.Lock()
        self.queue = queue.Queue()
        self.worker = None
        self.closed = False
        self.last_quote = None
        self.quote_time = 0

    @recording_guard
    def destination(self, name):
        self.take(name)
        return self.folder / "transcriptions" / name

    @recording_guard
    def configuration(self, name):
        return {
            "model": MODEL,
            "credentials": self.credentials.status(),
            "state": self.job(name).snapshot(),
            "seconds": take_duration(self.plan, self.take(name)[1]),
        }

    def quote(self, duration=None):
        with self.lock:
            if self.last_quote is None or time.monotonic() - self.quote_time > 300:
                self.last_quote = self.client.quote(self.plan.duration)
                self.quote_time = time.monotonic()
            result = dict(self.last_quote)
            duration = duration or self.plan.duration
            if result.get("available") and result.get("seconds"):
                ratio = duration / result["seconds"]
                for key in ("minimum_usd", "maximum_usd"):
                    result[key] *= ratio
            result["seconds"] = duration
            return result

    @recording_guard
    def job(self, name):
        take, manifest = self.take(name)
        with self.lock:
            if name not in self.jobs:
                job = TranscriptionJob(name)
                path = self.destination(name) / "transcript-review.json"
                if path.is_file():
                    report = json.loads(path.read_text(encoding="utf-8"))
                    if report.get("plan_sha256") == plan_hash(self.plan) and report.get(
                        "audio_sha256"
                    ) == manifest.get("audio_sha256") == file_hash(take):
                        job.update(
                            status="ready",
                            percent=100,
                            message=(
                                f"Review ready: {report['flagged_cues']} "
                                "chapters flagged"
                            ),
                            reported_cost_usd=report["reported_cost_usd"],
                            cost_complete=report["cost_complete"],
                        )
                self.jobs[name] = job
            return self.jobs[name]

    @recording_guard
    def start(self, name):
        job = self.job(name)
        if job.snapshot()["status"] == "ready":
            return job.snapshot()
        self.credentials.key()
        with self.lock:
            if self.closed:
                raise ValueError("Studio is shutting down")
            if job.snapshot()["status"] in {"queued", "running", "cancelling", "ready"}:
                return job.snapshot()
            job.cancelled.clear()
            job.update(
                status="queued", percent=0, message="Waiting for transcription worker"
            )
            self.queue.put(job)
            if self.worker is None:
                self.worker = threading.Thread(target=self._work, daemon=True)
                self.worker.start()
        return job.snapshot()

    def cancel(self, name):
        job = self.job(name)
        with job.condition:
            if job.state["status"] in {"queued", "running", "cancelling"}:
                job.cancelled.set()
                return job.update(
                    status="cancelling",
                    message=(
                        "Stopping before the next chunk. "
                        "A submitted request can still finish and be billed."
                    ),
                )
            return job.snapshot()

    def close(self):
        with self.lock:
            self.closed = True
            for job in self.jobs.values():
                job.cancelled.set()
                job.update(
                    status="cancelled",
                    message="Studio stopped; completed chunks preserved",
                )
            self.queue.put(None)
        if self.worker:
            self.worker.join(timeout=1)

    def _work(self):
        while True:
            job = self.queue.get()
            if job is None:
                return
            try:
                self._prepare(job)
            except ExportCancelled:
                job.update(
                    status="cancelled",
                    message="Stopped; completed chunks are cached for resume",
                )
            except Exception as error:
                # External exceptions may contain credentials; use our safe messages.
                message = (
                    str(error)
                    if isinstance(error, ValueError)
                    else "Transcription failed; completed chunks are cached"
                )
                job.update(status="error", message=message)
            finally:
                self.on_complete()

    def _prepare(self, job):
        runner = ProcessRunner(job.cancelled)
        take, manifest = self.take(job.name)
        digest = file_hash(take)
        if digest != manifest.get("audio_sha256"):
            raise ValueError(
                "WAV differs from its session; save or restore a matching take first"
            )
        with wave.open(str(take), "rb") as audio:
            duration = audio.getnframes() / audio.getframerate()
            duration = take_duration(self.plan, manifest, duration)
            if audio.getnchannels() != 1 or audio.getsampwidth() != 2:
                raise ValueError("Expected the saved full-timeline mono PCM16 WAV")
        folder = self.destination(job.name)
        folder.mkdir(parents=True, exist_ok=True)
        cache = folder / "chunks"
        cache.mkdir(exist_ok=True)
        job.update(status="running", message="Fetching current pricing")
        quote = self.quote(duration)
        chunks = []
        ranges = chunk_ranges(self.plan, timed_cues(self.plan, manifest))
        for index, window in enumerate(ranges):
            if job.cancelled.is_set():
                raise ExportCancelled()
            fingerprint = hashlib.sha256(
                json.dumps(
                    {
                        "audio": digest,
                        "plan": plan_hash(self.plan),
                        "model": MODEL,
                        "profile": PROFILE,
                        **window,
                    },
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            cached = cache / (fingerprint + ".json")
            result = (
                json.loads(cached.read_text(encoding="utf-8"))
                if cached.is_file()
                else None
            )
            if result is None:
                context_start = max(0, window["start"] - 1)
                context_end = min(duration, window["end"] + 1)
                job.update(
                    percent=round(index / len(ranges) * 100, 1),
                    message=f"Recognizing audio chunk {index + 1} / {len(ranges)}",
                )
                with tempfile.TemporaryDirectory(
                    prefix="audio-", dir=folder
                ) as temporary:
                    clip = Path(temporary) / "chunk.flac"
                    runner.run(
                        [
                            ffmpeg(),
                            "-y",
                            "-v",
                            "error",
                            "-ss",
                            str(context_start),
                            "-i",
                            str(take),
                            "-t",
                            str(context_end - context_start),
                            "-vn",
                            "-ac",
                            "1",
                            "-ar",
                            "16000",
                            "-c:a",
                            "flac",
                            "-compression_level",
                            "5",
                            str(clip),
                        ],
                        check=True,
                    )
                    if job.cancelled.is_set():
                        raise ExportCancelled()
                    response = self.client.transcribe(
                        clip.read_bytes(), self.credentials.key()
                    )
                # Cache the paid response even if cancellation arrived mid-request.
                result = {
                    **normalize(response, context_start, context_end),
                    "cue": window["cue"],
                }
                result["start"], result["end"] = window["start"], window["end"]
                if result["words"]:
                    result["words"] = [
                        word
                        for word in result["words"]
                        if window["start"]
                        <= (word["start"] + word["end"]) / 2
                        < window["end"]
                    ]
                    result["text"] = " ".join(word["text"] for word in result["words"])
                result["segments"] = []
                write_json(cached, result)
            chunks.append(result)
            job.update(
                percent=round((index + 1) / len(ranges) * 99, 1),
                reported_cost_usd=sum(chunk["cost_usd"] or 0 for chunk in chunks),
                cost_complete=all(chunk["cost_usd"] is not None for chunk in chunks),
            )
        if job.cancelled.is_set():
            raise ExportCancelled()
        if file_hash(take) != digest:
            raise ValueError(
                "Saved WAV changed during transcription; review was not finalized"
            )
        report = write_results(self.plan, take, folder, chunks, quote, manifest)
        job.update(
            status="ready",
            percent=100,
            message=(f"Review ready: {report['flagged_cues']} chapters flagged"),
            reported_cost_usd=report["reported_cost_usd"],
            cost_complete=report["cost_complete"],
        )
