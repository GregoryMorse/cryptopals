"""Single-server export jobs and persistent native-resolution thumbnail portraits."""

import json
import queue
import re
import shutil
import subprocess
import threading

from PIL import Image

from manimext.camera import camera_clips
from manimext.captions import script_srt
from manimext.cleanup import recording_guard
from manimext.delivery import upload_fields, write_upload_page
from manimext.jobs import ExportCancelled, ProcessRunner
from manimext.portrait import compose_thumbnail
from manimext.production import (
    current_video,
    ffmpeg,
    file_hash,
    finish,
    plan_hash,
    render_thumbnail,
)
from manimext.timing import refine_timing, take_duration, timed_cues, timing_hash
from manimext.transcription import FILES as TRANSCRIPT_FILES
from manimext.transcription import TranscriptionJobs

TAKE_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}")
COMMON_FILES = {
    "thumbnail.png": "image/png",
    "thumbnail-base.png": "image/png",
    "portrait.png": "image/png",
    "UPLOAD.html": "text/html; charset=utf-8",
    "title.txt": "text/plain; charset=utf-8",
    "description.txt": "text/plain; charset=utf-8",
    "tags.txt": "text/plain; charset=utf-8",
    "pinned_comment.txt": "text/plain; charset=utf-8",
    "upload-fields.json": "application/json",
    "delivery.json": "application/json",
    "timing-final.json": "application/json",
}


def delivery_files(plan):
    return {
        **COMMON_FILES,
        **TRANSCRIPT_FILES,
        plan.artifacts["video"]: "video/mp4",
        plan.artifacts["captions"]: "application/x-subrip; charset=utf-8",
    }


class DeliveryJob:
    def __init__(self, take_id):
        self.take_id = take_id
        self.cancelled = threading.Event()
        self.condition = threading.Condition()
        self.thumbnail_lock = threading.Lock()
        self.state = {
            "status": "idle",
            "percent": 0,
            "message": "Ready to prepare",
            "thumbnail_ready": False,
            "version": 0,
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


class DeliveryJobs:
    def __init__(self, plan, folder):
        self.plan, self.folder = plan, folder
        self.files = delivery_files(plan)
        self.recording_lock = threading.RLock()
        self.on_complete = lambda: None
        self.transcription = TranscriptionJobs(
            plan, folder, self.take, recording_lock=self.recording_lock
        )
        self.jobs = {}
        self.lock = threading.Lock()
        self.queue = queue.Queue()
        self.closed = False
        self.worker = None

    @recording_guard
    def take(self, name):
        if not isinstance(name, str) or not TAKE_ID.fullmatch(name):
            raise ValueError("Invalid saved take")
        take = self.folder / "takes" / (name + ".wav")
        manifest = take.with_suffix(".json")
        if not take.is_file() or not manifest.is_file():
            raise ValueError("Save WAV + session first")
        data = json.loads(manifest.read_text(encoding="utf-8"))
        if data.get("plan_sha256") != plan_hash(self.plan):
            raise ValueError("This take belongs to another script revision")
        return take, data

    @recording_guard
    def latest(self):
        for path in sorted((self.folder / "takes").glob("*.json"), reverse=True):
            try:
                self.take(path.stem)
                return path.stem
            except (ValueError, KeyError):
                continue
        return None

    @recording_guard
    def resolve(self, audio_hash, camera):
        for path in sorted((self.folder / "takes").glob("*.json"), reverse=True):
            try:
                take, data = self.take(path.stem)
                if (
                    data.get("audio_sha256") == audio_hash
                    and data.get("camera", {}) == camera
                ):
                    if file_hash(take) == audio_hash:
                        return path.stem
            except (ValueError, KeyError):
                continue
        return None

    @recording_guard
    def destination(self, name):
        self.take(name)
        path = self.folder / "deliveries" / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    @recording_guard
    def job(self, name):
        self.take(name)
        with self.lock:
            return self.jobs.setdefault(name, DeliveryJob(name))

    @recording_guard
    def start(self, name):
        job = self.job(name)
        with self.lock:
            if self.closed:
                raise ValueError("Studio is shutting down")
            if job.snapshot()["status"] in {"queued", "running", "cancelling", "ready"}:
                return job.snapshot()
            job.cancelled.clear()
            job.update(
                status="queued", percent=0, message="Waiting for the export worker"
            )
            self.queue.put(job)
            if self.worker is None:
                self.worker = threading.Thread(target=self._work, daemon=True)
                self.worker.start()
        return job.snapshot()

    def cancel(self, name):
        job = self.job(name)
        if job.snapshot()["status"] not in {"queued", "running", "cancelling"}:
            return job.snapshot()
        job.cancelled.set()
        return job.update(status="cancelling", message="Stopping export")

    def close(self):
        self.transcription.close()
        with self.lock:
            self.closed = True
            for job in self.jobs.values():
                job.cancelled.set()
                job.update(status="cancelled", message="Studio stopped")
            self.queue.put(None)
        if self.worker:
            self.worker.join(timeout=3)

    @recording_guard
    def configuration(self, name):
        _, manifest = self.take(name)
        folder = self.destination(name)
        layout = folder / "thumbnail-layout.json"
        return {
            "take": name,
            "artifacts": self.plan.artifacts,
            "presentation": self.plan.presentation,
            "title": self.plan.title,
            "fields": upload_fields(self.plan, manifest),
            "recording": self.plan.recording,
            "camera": manifest.get("camera", {}),
            "thumbnail": self.plan.thumbnail,
            "placement": json.loads(layout.read_text(encoding="utf-8"))
            if layout.is_file()
            else self.plan.thumbnail["portrait_presets"]["bottom-right"],
            "has_portrait": (folder / "portrait.png").is_file(),
            "state": self.job(name).snapshot(),
            "transcription": self.transcription.configuration(name),
        }

    @recording_guard
    def portrait(self, name, data, geometry):
        job = self.job(name)
        with job.thumbnail_lock:
            result = compose_thumbnail(self.destination(name), data, geometry)
            job.update(thumbnail_ready=True)
            return result

    def _work(self):
        while True:
            job = self.queue.get()
            if job is None:
                return
            try:
                if job.cancelled.is_set():
                    raise ExportCancelled()
                job.update(status="running", message="Preparing thumbnail and captions")
                self._prepare(job)
                job.update(
                    status="ready", percent=100, message="4K YouTube package ready"
                )
            except ExportCancelled:
                job.update(
                    status="cancelled",
                    message="Export stopped; saved takes and portraits are preserved",
                )
            except Exception as error:
                message = str(error)
                if isinstance(error, subprocess.CalledProcessError):
                    stderr = error.stderr or b""
                    message = (
                        stderr.decode(errors="replace")
                        if isinstance(stderr, bytes)
                        else stderr
                    )[-1800:]
                job.update(status="error", message=message or "Export failed")
            finally:
                self.on_complete()

    def _prepare(self, job):
        runner = ProcessRunner(job.cancelled)
        folder = self.destination(job.take_id)
        take, manifest = self.take(job.take_id)
        # Prepare these before encoding so the portrait editor can be used immediately.
        with job.thumbnail_lock:
            base = folder / "thumbnail-base.png"
            if not base.is_file():
                thumbnail = self.folder / self.plan.artifacts["thumbnail_source"]
                valid = False
                if thumbnail.is_file():
                    with Image.open(thumbnail) as image:
                        valid = image.size == (3840, 2160)
                if not valid:
                    thumbnail = render_thumbnail(self.plan, runner=runner)
                shutil.copy2(thumbnail, base)
            if not (folder / "thumbnail.png").is_file():
                shutil.copy2(base, folder / "thumbnail.png")
        job.update(thumbnail_ready=True, percent=1)
        aligned = bool(manifest.get("timing", {}).get("align_with_whisper"))
        if aligned:
            job.update(percent=1, message="Whisper is refining narration timing")
            state = self.transcription.start(job.take_id)
            asr = self.transcription.job(job.take_id)
            while state["status"] not in {"ready", "error", "cancelled"}:
                if job.cancelled.is_set():
                    self.transcription.cancel(job.take_id)
                    raise ExportCancelled()
                job.update(
                    percent=round(1 + state["percent"] * 0.1, 1),
                    message="Whisper alignment: " + state["message"],
                )
                state = asr.snapshot(state["version"])
            if state["status"] != "ready":
                raise ValueError(
                    state["message"]
                    + " Disable final Whisper alignment to use the live timing."
                )
            transcript = json.loads(
                (
                    self.transcription.destination(job.take_id) / "transcript.json"
                ).read_text(encoding="utf-8")
            )
            manifest = refine_timing(self.plan, manifest, transcript["chunks"])
            (folder / "timing-final.json").write_text(
                json.dumps(manifest["timing"], indent=2), encoding="utf-8"
            )

        captions = script_srt(
            self.plan,
            folder / self.plan.artifacts["captions"],
            cues=timed_cues(self.plan, manifest),
        )
        write_upload_page(
            self.plan,
            folder,
            self.plan.artifacts["video"],
            captions="script",
            manifest=manifest,
        )
        job.update(
            thumbnail_ready=True,
            percent=11 if aligned else 1,
            message="Checking the saved take",
        )
        video = current_video(self.plan, "film")
        camera_clips(
            manifest.get("camera", {}), take.parent, take_duration(self.plan, manifest)
        )
        source_hash = file_hash(video)
        target = folder / self.plan.artifacts["video"]
        report_path = folder / "delivery.json"
        report = (
            json.loads(report_path.read_text(encoding="utf-8"))
            if report_path.is_file()
            else {}
        )
        matches = (
            target.is_file()
            and report.get("plan_sha256") == plan_hash(self.plan)
            and report.get("audio_sha256")
            == manifest.get("audio_sha256")
            == file_hash(take)
            and report.get("camera", {}) == manifest.get("camera", {})
            and report.get("timing_sha256") == timing_hash(manifest)
            and report.get("video_sha256") == file_hash(target)
            and report.get("source_video_sha256") == source_hash
        )

        def advance(fraction, message):
            job.update(
                percent=round(
                    min(
                        99,
                        max(
                            11 if aligned else 1,
                            (11 + 88 * fraction) if aligned else fraction * 100,
                        ),
                    ),
                    1,
                ),
                message=message,
            )

        if matches:
            if report.get("captions_sha256") != file_hash(captions):
                advance(
                    0.1,
                    "Adding script captions to the existing MP4 (no video re-encoding)",
                )
                pending = folder / "captions.pending.mp4"
                try:
                    runner.run(
                        [
                            ffmpeg(),
                            "-y",
                            "-v",
                            "warning",
                            "-i",
                            str(target),
                            "-i",
                            str(captions),
                            "-map",
                            "0:v:0",
                            "-map",
                            "0:a:0",
                            "-map",
                            "1:0",
                            "-c:v",
                            "copy",
                            "-c:a",
                            "copy",
                            "-c:s",
                            "mov_text",
                            "-metadata:s:s:0",
                            "language=eng",
                            "-movflags",
                            "+faststart",
                            str(pending),
                        ],
                        check=True,
                        on_time=lambda seconds: advance(
                            0.1
                            + 0.85
                            * min(1, seconds / take_duration(self.plan, manifest)),
                            "Adding captions and optimizing MP4 playback",
                        ),
                    )
                    pending.replace(target)
                finally:
                    pending.unlink(missing_ok=True)
            report.update(
                source_video_sha256=source_hash,
                captions_sha256=file_hash(captions),
                caption_source="script",
                captions_status="Script SRT; estimated timings; review required",
                video_sha256=file_hash(target),
            )
            report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            verification = folder / "verification.json"
            if verification.is_file():
                data = json.loads(verification.read_text(encoding="utf-8"))
                data["video_sha256"] = report["video_sha256"]
                data["video_bytes"] = target.stat().st_size
                data["caption_source"] = "script"
                data["captions_status"] = report["captions_status"]
                verification.write_text(json.dumps(data, indent=2), encoding="utf-8")
        else:
            finish(
                self.plan,
                video,
                take,
                captions,
                destination=folder,
                runner=runner,
                caption_source="script",
                timing_override=manifest.get("timing"),
                on_progress=advance,
                progress=lambda *_a, **_k: None,
            )
        if job.cancelled.is_set():
            raise ExportCancelled()
        write_upload_page(
            self.plan, folder, target.name, captions="script", manifest=manifest
        )
