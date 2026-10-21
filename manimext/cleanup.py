"""Remove superseded recordings while preserving referenced media and final cuts."""

import json
import re
import shutil
from functools import wraps

TAKE_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}")
CAMERA_NAME = re.compile(r"camera-[a-f0-9]{32}\.webm")
OWNER_ID = re.compile(r"[a-f0-9-]{32,36}")
ACTIVE = {"queued", "running", "cancelling"}


def recording_guard(method):
    """Serialize file operations against retake cleanup, including job submission."""

    @wraps(method)
    def guarded(self, *args, **kwargs):
        with self.recording_lock:
            return method(self, *args, **kwargs)

    return guarded


def camera_files(manifest):
    camera = manifest.get("camera", {})
    if not isinstance(camera, dict) or not isinstance(camera.get("clips", []), list):
        raise ValueError("Invalid camera metadata")
    clips = camera.get("clips", [])
    if any(not isinstance(clip, dict) for clip in clips):
        raise ValueError("Invalid camera clips")
    return {
        clip["file"]
        for clip in clips
        if isinstance(clip.get("file"), str) and CAMERA_NAME.fullmatch(clip["file"])
    }


class RecordingCleanup:
    """Pin open tabs and in-flight uploads while collecting superseded files."""

    def __init__(self, folder, deliveries):
        self.folder = folder.absolute()
        self.deliveries = deliveries
        self.lock = deliveries.recording_lock
        self.owners = {}
        self.closed_owners = set()
        self.obsolete = set()
        self.pending_takes = set()
        self.enabled = False
        self.last_result = {"files": 0, "bytes": 0, "deferred": 0, "warnings": []}
        deliveries.on_complete = self.collect
        deliveries.transcription.on_complete = self.collect

    def identity(self, owner, generation):
        if not (
            isinstance(owner, str)
            and OWNER_ID.fullmatch(owner)
            and isinstance(generation, str)
            and OWNER_ID.fullmatch(generation)
        ):
            raise ValueError("Invalid recording identity")
        return owner, generation

    def uploaded(self, owner, generation, name):
        self.identity(owner, generation)
        if not CAMERA_NAME.fullmatch(name):
            raise ValueError("Invalid camera filename")
        with self.lock:
            if owner in self.closed_owners:
                self.collect()
                return
            state = self.owners.setdefault(
                owner, {"clips": set(), "take": None, "uploads": {}}
            )
            state["uploads"].setdefault(generation, set()).add(name)

    def validate(self, data):
        if not isinstance(data, dict):
            raise ValueError("Expected recording cleanup metadata")
        owner, generation = self.identity(data.get("owner"), data.get("generation"))
        action = data.get("action", "retain")
        if not isinstance(action, str) or action not in {
            "retain",
            "fresh",
            "retake",
            "save",
            "release",
        }:
            raise ValueError("Invalid recording cleanup action")
        clips = data.get("clips", [])
        if (
            not isinstance(clips, list)
            or len(clips) > 10000
            or any(
                not isinstance(name, str) or not CAMERA_NAME.fullmatch(name)
                for name in clips
            )
        ):
            raise ValueError("Invalid retained camera files")
        take, supersedes = data.get("take"), data.get("supersedes")
        if any(
            value is not None
            and (not isinstance(value, str) or not TAKE_ID.fullmatch(value))
            for value in (take, supersedes)
        ):
            raise ValueError("Invalid retained take")
        return owner, generation, action, clips, take, supersedes

    def update(self, data):
        owner, generation, action, clips, take, supersedes = self.validate(data)
        with self.lock:
            if action == "release":
                self.closed_owners.add(owner)
                self.owners.pop(owner, None)
            elif owner in self.closed_owners:
                return self.collect()
            else:
                state = self.owners.setdefault(
                    owner, {"clips": set(), "take": None, "uploads": {}}
                )
                state["clips"], state["take"] = set(clips), take
                # Earlier upload generations were settled before this edit.
                current = state["uploads"].get(generation, set())
                state["uploads"] = {} if data.get("settled") else {generation: current}
            if action == "save" and take:
                self.obsolete.discard(take)
            if action in {"fresh", "save"}:
                self.obsolete.update(self.take_ids() - ({take} if take else set()))
            elif action == "retake" and supersedes:
                self.obsolete.add(supersedes)
            if action in {"fresh", "retake", "save"}:
                self.enabled = True
            return self.collect()

    def take_ids(self):
        names = {
            p.stem
            for p in (self.folder / "takes").iterdir()
            if p.suffix in {".wav", ".json"} and TAKE_ID.fullmatch(p.stem)
        }
        for parent in ("transcriptions", "deliveries"):
            path = self.folder / parent
            if path.is_dir():
                for entry in path.iterdir():
                    match = TAKE_ID.match(entry.name)
                    if match and (
                        entry.name == match[0]
                        or entry.name.startswith(match[0] + "-captions-")
                    ):
                        names.add(match[0])
        return names

    def safe(self, path):
        """Reject links/junctions rather than deleting through them."""
        if self.folder.resolve() != self.folder:
            raise ValueError("Linked recording output folders are protected")
        relative = path.relative_to(self.folder)
        current = self.folder
        for part in relative.parts:
            current /= part
            if current.is_symlink() or getattr(current, "is_junction", lambda: False)():
                raise ValueError("Linked recording paths are protected")
        if not path.resolve().is_relative_to(self.folder):
            raise ValueError("Recording path escapes its output folder")
        return path

    def manifest(self, path):
        self.safe(path)
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid session metadata")
        return data

    def collect(self):
        try:
            return self._collect()
        except (OSError, ValueError):
            self.last_result = {
                "files": 0,
                "bytes": 0,
                "deferred": len(self.obsolete),
                "warnings": [
                    "Cleanup could not inspect a recording folder; will retry."
                ],
            }
            return dict(self.last_result)

    def _collect(self):
        with self.lock:
            if not self.enabled:
                return dict(self.last_result)
            result = {"files": 0, "bytes": 0, "deferred": 0, "warnings": []}
            protected = self.pending_takes | {
                state["take"] for state in self.owners.values() if state["take"]
            }
            clips = set()
            for state in self.owners.values():
                clips.update(state["clips"])
                for uploaded in state["uploads"].values():
                    clips.update(uploaded)
            for manager in (self.deliveries, self.deliveries.transcription):
                with manager.lock:
                    protected.update(
                        name
                        for name, job in manager.jobs.items()
                        if job.snapshot()["status"] in ACTIVE
                    )
            finished = set()
            parent = self.folder / "deliveries"
            if parent.is_dir():
                for entry in parent.iterdir():
                    match = TAKE_ID.match(entry.name)
                    if not match:
                        continue
                    try:
                        self.safe(entry)
                        # An MP4 may be the only surviving final-cut marker. Keep it.
                        if any(
                            p.name == self.deliveries.plan.artifacts["video"]
                            or (
                                not p.name.endswith(".pending.mp4")
                                and not p.name.endswith(".tmp.mp4")
                            )
                            for p in entry.glob("*.mp4")
                        ):
                            finished.add(match[0])
                            clips.update(
                                camera_files(self.manifest(entry / "delivery.json"))
                            )
                    except (OSError, ValueError):
                        protected.add(match[0])
                        result["warnings"].append(
                            "A delivery could not be inspected; preserved it."
                        )
            protected.update(finished)
            delete = self.obsolete - protected
            # Inspect every retained session before deleting anything. If metadata is
            # unreadable, conservatively keep all camera footage for this collection.
            camera_safe = True
            for path in (self.folder / "takes").glob("*.json"):
                if not TAKE_ID.fullmatch(path.stem) or path.stem in delete:
                    continue
                try:
                    clips.update(camera_files(self.manifest(path)))
                except (OSError, ValueError, TypeError):
                    camera_safe = False
                    result["warnings"].append(
                        "Unreadable session: camera footage was preserved."
                    )
            for name in sorted(delete):
                targets = [
                    self.folder / "takes" / (name + suffix)
                    for suffix in (".wav", ".json")
                ]
                targets.append(self.folder / "transcriptions" / name)
                if parent.is_dir():
                    targets.extend(
                        p
                        for p in parent.iterdir()
                        if p.name == name or p.name.startswith(name + "-captions-")
                    )
                failed = False
                for path in targets:
                    if not path.exists() and not path.is_symlink():
                        continue
                    try:
                        self.remove(path, result)
                    except (OSError, ValueError):
                        failed = True
                        result["warnings"].append(
                            "An obsolete file is busy or linked; cleanup will retry."
                        )
                if not failed:
                    self.obsolete.discard(name)
                    for manager in (self.deliveries, self.deliveries.transcription):
                        with manager.lock:
                            manager.jobs.pop(name, None)
            if camera_safe:
                # Re-read any sessions whose removal failed before collecting clips.
                for path in (self.folder / "takes").glob("*.json"):
                    if path.stem in self.obsolete:
                        try:
                            clips.update(camera_files(self.manifest(path)))
                        except (OSError, ValueError, TypeError):
                            camera_safe = False
                if camera_safe:
                    for path in (self.folder / "takes").glob("camera-*.webm"):
                        if CAMERA_NAME.fullmatch(path.name) and path.name not in clips:
                            try:
                                self.remove(path, result)
                            except (OSError, ValueError):
                                result["warnings"].append(
                                    "A camera clip is busy; cleanup will retry."
                                )
            result["deferred"] = len(self.obsolete - finished)
            result["warnings"] = list(dict.fromkeys(result["warnings"]))
            self.last_result = result
            return dict(result)

    def remove(self, path, result):
        self.safe(path)
        if path.is_dir():
            # Preflight the complete tree before recursive deletion.
            pending, files = [path], []
            while pending:
                for child in self.safe(pending.pop()).iterdir():
                    self.safe(child)
                    if child.is_dir():
                        pending.append(child)
                    else:
                        files.append(child)
            size = sum(child.stat().st_size for child in files)
            shutil.rmtree(path)
            result["files"] += len(files)
            result["bytes"] += size
        else:
            size = path.stat().st_size
            path.unlink()
            result["files"] += 1
            result["bytes"] += size
