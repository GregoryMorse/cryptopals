"""Loopback studio, private media playback, and revision-aware take restoration."""

import io
import json
import os
import re
import secrets
import socket
import threading
import uuid
import wave
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from manimext.camera import camera_clips
from manimext.cleanup import RecordingCleanup
from manimext.deepgram import Deepgram
from manimext.production import file_hash, output_dir, plan_hash, probe_video
from manimext.publishing import DeliveryJobs
from manimext.studio_process import (
    APPLICATION,
    STUDIO_PORT,
    bind_studio,
    launch_lock,
    stop_running_studio,
)
from manimext.timing import MAX_TAKE_SECONDS, speech_beats, take_duration
from manimext.transcription import FILES as TRANSCRIPT_FILES

ASSETS = Path(__file__).parent / "studio"
STUDIO_VERSION = 9
CAMERA_NAME = re.compile(r"camera-[a-f0-9]{32}\.webm")


class StudioServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_close(self):
        if hasattr(self, "deliveries"):
            self.deliveries.close()
        super().server_close()

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def studio_routes(plan, video: Path, *, prefix=""):
    info = probe_video(video)
    if abs(info["duration"] - plan.duration) > 0.12:
        raise ValueError("Studio requires the full film, matching the plan duration")
    token = secrets.token_urlsafe(32)
    folder = output_dir(plan)
    takes = folder / "takes"
    takes.mkdir(exist_ok=True)
    allocated = set()
    deliveries = DeliveryJobs(plan, folder)
    cleanup = RecordingCleanup(folder, deliveries)
    cleanup.pending_takes = allocated
    deepgram = Deepgram(plan.root)
    files = deliveries.files
    revisions = []
    archive = folder / "revisions"
    if archive.is_dir():
        for entry in sorted(archive.iterdir()):
            if not re.fullmatch(r"[a-f0-9]{64}", entry.name):
                continue
            path = entry / "plan.json"
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if data.get("plan_sha256") == entry.name:
                    revisions.append(
                        {key: data[key] for key in ("plan_sha256", "duration", "cues")}
                    )
    configuration = {
        **plan.metadata(),
        "studio_version": STUDIO_VERSION,
        "studio_application": APPLICATION,
        "studio_workspace": str(plan.root),
        "studio_pid": os.getpid(),
        "studio_instance": uuid.uuid4().hex,
        "plan_sha256": plan_hash(plan),
        "recorded_video_sha256": file_hash(video),
        "token": token,
        "video": info,
        "studio_base": prefix,
        "revisions": revisions,
        "latest_saved_take": deliveries.latest(),
        "automatic_cleanup": True,
        "speech": {
            "beats": speech_beats(plan),
            "deepgram_configured": deepgram.configured(),
        },
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            # Private media URLs contain a session token; do not log them.
            pass

        def reply(self, status, data=b"", content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def html_asset(self, name):
            page = (ASSETS / name).read_text(encoding="utf-8")
            return page.replace(
                "<head>", '<head><base href="' + (prefix or "/") + '">', 1
            ).encode()

        def media(self, path, content_type):
            if not path.is_file():
                self.reply(404)
                return
            size = path.stat().st_size
            start, end = 0, size - 1
            partial = "Range" in self.headers
            if partial:
                try:
                    unit, value = self.headers["Range"].split("=", 1)
                    left, right = value.split("-", 1)
                    if unit != "bytes":
                        raise ValueError
                    start = int(left) if left else max(0, size - int(right))
                    end = min(int(right), size - 1) if left and right else size - 1
                    if not 0 <= start <= end < size:
                        raise ValueError
                except ValueError:
                    self.reply(416)
                    return
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", content_type)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(end - start + 1))
            if partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            if self.command == "HEAD":
                return
            try:
                with path.open("rb") as source:
                    source.seek(start)
                    remaining = end - start + 1
                    while remaining:
                        block = source.read(min(remaining, 65536))
                        if not block:
                            break
                        self.wfile.write(block)
                        remaining -= len(block)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            request = urlparse(self.path)
            path = request.path
            if path == "/config":
                self.reply(200, json.dumps(configuration).encode())
            elif path.startswith(("/publish/", "/delivery/")):
                supplied = parse_qs(request.query).get("token", [""])[0]
                if not secrets.compare_digest(supplied.encode(), token.encode()):
                    self.reply(403)
                    return
                try:
                    parts = path.strip("/").split("/")
                    if len(parts) == 2 and parts[0] == "publish":
                        deliveries.take(parts[1])
                        self.reply(
                            200,
                            self.html_asset("publish.html"),
                            "text/html; charset=utf-8",
                        )
                    elif len(parts) == 3 and parts[2] == "config":
                        self.reply(
                            200, json.dumps(deliveries.configuration(parts[1])).encode()
                        )
                    elif (
                        len(parts) == 3
                        and parts[2] == "events"
                        and self.command != "HEAD"
                    ):
                        self.events(deliveries.job(parts[1]))
                    elif len(parts) == 3 and parts[2] == "audio":
                        take, _ = deliveries.take(parts[1])
                        self.media(take, "audio/wav")
                    elif len(parts) == 4 and parts[2] == "transcription":
                        deliveries.take(parts[1])
                        if parts[3] == "quote":
                            self.reply(
                                200,
                                json.dumps(
                                    deliveries.transcription.quote(
                                        take_duration(
                                            plan, deliveries.take(parts[1])[1]
                                        )
                                    )
                                ).encode(),
                            )
                        elif parts[3] == "events" and self.command != "HEAD":
                            self.events(deliveries.transcription.job(parts[1]))
                        else:
                            self.reply(404)
                    elif len(parts) == 4 and parts[2] == "files" and parts[3] in files:
                        file = (
                            deliveries.transcription.destination(parts[1])
                            if parts[3] in TRANSCRIPT_FILES
                            else deliveries.destination(parts[1])
                        ) / parts[3]
                        if parts[3] == "UPLOAD.html" and file.is_file():
                            page = file.read_text(encoding="utf-8")
                            page = re.sub(
                                r'(href|src)="([^"/?]+)"',
                                lambda match: (
                                    f'{match[1]}="{match[2]}?token={token}"'
                                    if match[2] in files
                                    else match[0]
                                ),
                                page,
                            )
                            self.reply(200, page.encode(), files[parts[3]])
                        else:
                            self.media(file, files[parts[3]])
                    else:
                        self.reply(404)
                except (ValueError, KeyError) as error:
                    self.reply(400, json.dumps({"error": str(error)}).encode())
            elif path == "/video":
                self.media(video, "video/mp4")
            elif path.startswith("/takes/"):
                name = path.removeprefix("/takes/")
                supplied = parse_qs(request.query).get("token", [""])[0]
                if not secrets.compare_digest(supplied.encode(), token.encode()):
                    self.reply(403)
                elif not CAMERA_NAME.fullmatch(name):
                    self.reply(404)
                else:
                    self.media(takes / name, "video/webm")
            else:
                name = "index.html" if path == "/" else path.removeprefix("/")
                if name not in {
                    "index.html",
                    "routing.mjs",
                    "retakes.mjs",
                    "plan-picker.mjs",
                    "publish.js",
                    "publish.css",
                    "transcription.mjs",
                    "speech.mjs",
                    "placement.mjs",
                    "portrait-worker.mjs",
                    "app.js",
                    "studio.css",
                    "capture.js",
                    "timeline.mjs",
                    "camera.mjs",
                    "matte.mjs",
                    "background-green.png",
                    "background-blue.png",
                    "pacing.mjs",
                    "preview.mjs",
                    "recording.mjs",
                    "session.mjs",
                }:
                    self.reply(404)
                    return
                content_type = {
                    "html": "text/html; charset=utf-8",
                    "css": "text/css",
                    "js": "text/javascript",
                    "mjs": "text/javascript",
                    "png": "image/png",
                }[name.rsplit(".", 1)[1]]
                data = (
                    self.html_asset(name)
                    if name.endswith(".html")
                    else (ASSETS / name).read_bytes()
                )
                self.reply(200, data, content_type)

        def events(self, job):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            version = None
            try:
                while True:
                    state = job.snapshot(version)
                    version = state["version"]
                    self.wfile.write(("data: " + json.dumps(state) + "\n\n").encode())
                    self.wfile.flush()
                    if state["status"] in {"ready", "error", "cancelled"}:
                        break
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

        def do_POST(self):
            expected_origin = f"http://127.0.0.1:{self.server.server_port}"
            if self.headers.get(
                "Origin"
            ) != expected_origin or not secrets.compare_digest(
                self.headers.get("X-Studio-Token", "").encode(), token.encode()
            ):
                # Closing with unread request bytes can reset the socket on Windows
                # before the client receives its 403. Drain only small bounded bodies.
                timeout = self.connection.gettimeout()
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if 0 < length <= 64 * 1024:
                        self.connection.settimeout(1)
                        self.rfile.read(length)
                except (ValueError, OSError):
                    pass
                finally:
                    self.connection.settimeout(timeout)
                self.reply(403)
                return
            with deliveries.recording_lock:
                self.post()

        def post(self):
            if self.path == "/shutdown":
                self.reply(200, json.dumps({"stopped": True}).encode())
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = (
                    32 * 1024 * 1024
                    if self.path.endswith("/thumbnail")
                    else 64 * 1024
                    if self.path.startswith("/delivery/")
                    or self.path in {"/speech/session", "/recording"}
                    else 256 * 1024 * 1024
                    if self.path == "/camera"
                    else 4 * 1024 * 1024
                    if self.path == "/manifest"
                    else int(MAX_TAKE_SECONDS * 96000 + 65536)
                )
                if not 0 < length <= limit:
                    raise ValueError("Invalid upload length")
                body = self.rfile.read(length)
                if len(body) != length:
                    raise ValueError("Incomplete upload")
                if self.path == "/recording":
                    result = cleanup.update(json.loads(body))
                    configuration["latest_saved_take"] = deliveries.latest()
                    self.reply(200, json.dumps(result).encode())
                elif self.path == "/speech/session":
                    self.reply(200, json.dumps(deepgram.grant()).encode())
                elif self.path == "/delivery/credentials":
                    data = json.loads(body)
                    self.reply(
                        200,
                        json.dumps(
                            deliveries.transcription.credentials.configure(
                                data["key"], data.get("remember", False)
                            )
                        ).encode(),
                    )
                elif self.path == "/delivery/credentials/forget":
                    self.reply(
                        200,
                        json.dumps(
                            deliveries.transcription.credentials.forget()
                        ).encode(),
                    )
                elif self.path == "/delivery/transcription/start":
                    data = json.loads(body)
                    self.reply(
                        202,
                        json.dumps(
                            deliveries.transcription.start(data["take"])
                        ).encode(),
                    )
                elif self.path == "/delivery/transcription/cancel":
                    data = json.loads(body)
                    self.reply(
                        200,
                        json.dumps(
                            deliveries.transcription.cancel(data["take"])
                        ).encode(),
                    )
                elif self.path == "/delivery/start":
                    data = json.loads(body)
                    self.reply(202, json.dumps(deliveries.start(data["take"])).encode())
                elif self.path == "/delivery/resolve":
                    data = json.loads(body)
                    self.reply(
                        200,
                        json.dumps(
                            {
                                "take": deliveries.resolve(
                                    data["audio_sha256"], data.get("camera", {})
                                )
                            }
                        ).encode(),
                    )
                elif self.path == "/delivery/cancel":
                    self.reply(
                        200,
                        json.dumps(
                            deliveries.cancel(json.loads(body)["take"])
                        ).encode(),
                    )
                elif self.path.startswith("/delivery/") and self.path.endswith(
                    "/thumbnail"
                ):
                    parts = self.path.strip("/").split("/")
                    if len(parts) != 3:
                        raise ValueError("Invalid thumbnail request")
                    result = deliveries.portrait(
                        parts[1],
                        body,
                        json.loads(self.headers.get("X-Thumbnail-Placement", "{}")),
                    )
                    self.reply(201, json.dumps(result).encode())
                elif self.path == "/camera":
                    import av
                    from av.error import FFmpegError

                    try:
                        with av.open(io.BytesIO(body)) as recording:
                            streams = recording.streams.video
                            if len(streams) != 1 or recording.streams.audio:
                                raise ValueError("Expected video-only WebM")
                            if not (
                                0 < streams[0].width <= 16384
                                and 0 < streams[0].height <= 16384
                            ):
                                raise ValueError("Invalid camera frame dimensions")
                            if recording.format.name not in {"matroska,webm", "webm"}:
                                raise ValueError("Expected WebM camera footage")
                            dimensions = {
                                "width": streams[0].width,
                                "height": streams[0].height,
                            }
                    except FFmpegError as error:
                        raise ValueError("Invalid camera recording") from error
                    owner = self.headers.get("X-Recording-Id")
                    generation = self.headers.get("X-Recording-Generation")
                    if owner is not None:
                        cleanup.identity(owner, generation)
                    name = "camera-" + uuid.uuid4().hex + ".webm"
                    path = takes / name
                    path.write_bytes(body)
                    if owner is not None:
                        cleanup.uploaded(owner, generation, name)
                    self.reply(
                        201,
                        json.dumps(
                            {"file": name, "sha256": file_hash(path), **dimensions}
                        ).encode(),
                    )
                elif self.path == "/take":
                    with wave.open(io.BytesIO(body), "rb") as audio:
                        rate = audio.getframerate()
                        duration = audio.getnframes() / rate
                        if (
                            rate != 48000
                            or audio.getnchannels() != 1
                            or audio.getsampwidth() != 2
                            or not 0 < duration <= MAX_TAKE_SECONDS
                        ):
                            raise ValueError("Expected full-timeline 48 kHz mono PCM16")
                    name = (
                        datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
                        + "-"
                        + uuid.uuid4().hex[:8]
                    )
                    (takes / f"{name}.wav").write_bytes(body)
                    allocated.add(name)
                    self.reply(201, json.dumps({"take": name}).encode())
                elif self.path == "/manifest":
                    data = json.loads(body)
                    recording = data.pop("recording_cleanup", None)
                    if recording is not None:
                        cleanup.validate(recording)
                    name = data.pop("take")
                    if name not in allocated:
                        raise ValueError("Unknown take")
                    if data["plan_sha256"] != plan_hash(plan):
                        raise ValueError("Plan mismatch")
                    with wave.open(str(takes / f"{name}.wav"), "rb") as audio:
                        duration = audio.getnframes() / audio.getframerate()
                    take_duration(plan, data, duration)
                    data["duration"] = duration
                    camera_clips(data.get("camera", {}), takes, duration)
                    data["plan_cues"] = configuration["cues"]
                    data["audio_sha256"] = file_hash(takes / f"{name}.wav")
                    data["recorded_video_sha256"] = configuration[
                        "recorded_video_sha256"
                    ]
                    data["created_utc"] = datetime.now(UTC).isoformat()
                    temporary = takes / f"{name}.json.tmp"
                    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
                    temporary.replace(takes / f"{name}.json")
                    allocated.discard(name)
                    result = None
                    if recording is not None:
                        result = cleanup.update(
                            {**recording, "action": "save", "take": name}
                        )
                    configuration["latest_saved_take"] = name
                    self.reply(
                        201,
                        json.dumps(
                            {"path": str(takes / f"{name}.wav"), "cleanup": result}
                        ).encode(),
                    )
                else:
                    self.reply(404)
            except (
                ValueError,
                KeyError,
                OSError,
                wave.Error,
                json.JSONDecodeError,
            ) as error:
                if (
                    self.path == "/manifest"
                    and "name" in locals()
                    and name in allocated
                ):
                    allocated.discard(name)
                    for suffix in (".wav", ".json.tmp"):
                        (takes / f"{name}{suffix}").unlink(missing_ok=True)
                self.reply(400, json.dumps({"error": str(error)}).encode())

    return Handler, configuration, deliveries


def studio_server(plan, video: Path, port=0, *, bind_and_activate=True):
    Handler, configuration, deliveries = studio_routes(plan, video)
    server = StudioServer(
        ("127.0.0.1", port), Handler, bind_and_activate=bind_and_activate
    )
    server.configuration = configuration
    server.deliveries = deliveries
    return server


def serve(plan, video: Path, open_browser=True):
    import webbrowser

    # Prepare and validate the replacement before stopping the current studio.
    server = studio_server(plan, video, STUDIO_PORT, bind_and_activate=False)
    worker = None
    try:
        with launch_lock(plan.root):
            if stop_running_studio(STUDIO_PORT, workspace=plan.root):
                print("Stopped the previous narration studio.", flush=True)
            bind_studio(server)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
        url = f"http://127.0.0.1:{STUDIO_PORT}"
        print(f"Narration studio: {url}", flush=True)
        if open_browser:
            webbrowser.open(url)
        worker.join()
    except KeyboardInterrupt:
        pass
    finally:
        if worker is not None:
            server.shutdown()
        server.server_close()
