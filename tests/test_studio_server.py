"""Exercise actual recorded-media playback and saving over loopback HTTP."""

import io
import json
import subprocess
import threading
import wave
from dataclasses import replace
from http.client import HTTPConnection

import pytest

import manimext.server as server_module
from manimext.plan import Cue, load_plan
from manimext.production import ffmpeg, file_hash, plan_hash


@pytest.fixture
def studio(tmp_path, monkeypatch):
    video = tmp_path / "film.mp4"
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=160x90:r=30:d=1",
            "-an",
            "-c:v",
            "libx264",
            str(video),
        ],
        check=True,
    )
    plan = replace(
        load_plan("1.1"),
        cues=(Cue("test", "Test", 1, "Test narration.", ""),),
    )
    monkeypatch.setattr(server_module, "output_dir", lambda _: tmp_path)
    server = server_module.studio_server(plan, video)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(method, path, body=None, headers=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    try:
        yield request, server, plan, tmp_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_recorded_camera_range_playback_and_native_4k_upload(studio):
    request, server, _, folder = studio
    config = server.configuration
    camera = folder / "fixture.webm"
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=green:s=3840x2160:r=30",
            "-frames:v",
            "1",
            "-an",
            "-c:v",
            "libvpx-vp9",
            "-deadline",
            "realtime",
            "-cpu-used",
            "8",
            str(camera),
        ],
        check=True,
    )
    headers = {
        "Origin": f"http://127.0.0.1:{server.server_port}",
        "X-Studio-Token": config["token"],
    }
    body = camera.read_bytes()
    status, _, uploaded = request("POST", "/camera", body, headers)
    assert status == 201
    clip = json.loads(uploaded)
    assert (clip["width"], clip["height"]) == (3840, 2160)
    assert clip["sha256"] == file_hash(camera)
    private = "/takes/" + clip["file"]
    assert request("GET", private)[0] == 403
    url = private + "?token=" + config["token"]
    status, response_headers, part = request(
        "GET", url, headers={"Range": "bytes=1-10"}
    )
    assert status == 206 and part == body[1:11]
    assert response_headers["Content-Range"] == f"bytes 1-10/{len(body)}"
    assert request("GET", url, headers={"Range": "bytes=-3"})[2] == body[-3:]
    status, response_headers, part = request("HEAD", url)
    assert status == 200 and part == b""
    assert int(response_headers["Content-Length"]) == len(body)
    assert request("GET", url, headers={"Range": "bytes=999999999-"})[0] == 416
    assert request("POST", "/camera", b"invalid", headers)[0] == 400
    assert request("POST", "/camera", body, {})[0] == 403


def test_saving_session_keeps_canonical_plan_and_audio(studio):
    request, server, plan, folder = studio
    headers = {
        "Origin": f"http://127.0.0.1:{server.server_port}",
        "X-Studio-Token": server.configuration["token"],
    }
    wav = io.BytesIO()
    with wave.open(wav, "wb") as audio:
        audio.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
        audio.writeframes(b"\0\0" * 48000)
    status, _, result = request("POST", "/take", wav.getvalue(), headers)
    assert status == 201
    take = json.loads(result)["take"]
    session = {
        "take": take,
        "plan_sha256": plan_hash(plan),
        "plan_cues": [],
        "camera": {"enabled": False},
    }
    status, _, result = request("POST", "/manifest", json.dumps(session), headers)
    assert status == 201
    saved = json.loads((folder / "takes" / (take + ".json")).read_text())
    assert saved["plan_cues"] == plan.timeline()
    assert saved["audio_sha256"] == file_hash(folder / "takes" / (take + ".wav"))
    assert request("GET", "/config")[0] == 200
    for color in ("green", "blue"):
        status, headers, body = request("GET", f"/background-{color}.png")
        assert status == 200 and headers["Content-Type"] == "image/png"
        assert body.startswith(b"\x89PNG")
    for asset in ("recording.mjs", "preview.mjs", "session.mjs", "matte.mjs"):
        assert request("GET", "/" + asset)[0] == 200


def test_joined_preview_preserves_chapter_frames(tmp_path, monkeypatch):
    import av

    import manimext.production as production

    plan = replace(
        load_plan("1.1"),
        cues=(
            Cue("red", "Red chapter", 0.2, "Red.", ""),
            Cue("green", "Green chapter", 0.3, "Green.", ""),
        ),
    )
    monkeypatch.setattr(production, "output_dir", lambda _: tmp_path)
    folder = tmp_path / "renders" / plan_hash(plan)
    folder.mkdir(parents=True)
    parts = []
    for cue, color in zip(plan.cues, ("red", "0x00ff00"), strict=True):
        path = folder / (cue.key + ".mp4")
        subprocess.run(
            [
                ffmpeg(),
                "-y",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                f"color=c={color}:s=1280x720:r=30:d={cue.duration}",
                "-an",
                "-c:v",
                "libx264",
                str(path),
            ],
            check=True,
        )
        parts.append(path)
    joined = production._join_clips(plan, "low", parts)
    pointer = json.loads((folder / "preview.json").read_text())
    assert pointer["file"] == joined.name
    assert [part["key"] for part in pointer["chapters"]] == ["red", "green"]
    assert abs(pointer["duration"] - 0.5) < 0.02
    with av.open(str(joined)) as movie:
        frames = list(movie.decode(video=0))
        assert len(frames) == 15
        first = frames[0].to_ndarray(format="rgb24")[360, 640]
        last = frames[-1].to_ndarray(format="rgb24")[360, 640]
        assert first[0] > first[1] + 100
        assert last[1] > last[0] + 100


def saved_publish_take(studio):
    request, server, plan, folder = studio
    name = "20261005T000000Z-abcdef12"
    take = folder / "takes" / (name + ".wav")
    with wave.open(str(take), "wb") as audio:
        audio.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
        audio.writeframes(b"\0\0" * 48000)
    take.with_suffix(".json").write_text(
        json.dumps(
            {
                "plan_sha256": plan_hash(plan),
                "audio_sha256": file_hash(take),
                "camera": {"enabled": False},
            }
        )
    )
    headers = {
        "Origin": f"http://127.0.0.1:{server.server_port}",
        "X-Studio-Token": server.configuration["token"],
    }
    return request, server, name, take, headers


def test_publishing_routes_are_private_and_resolve_loaded_audio(studio):
    request, server, name, take, headers = saved_publish_take(studio)
    token = server.configuration["token"]
    assert request("GET", "/publish/" + name)[0] == 403
    assert request("GET", f"/publish/{name}?token={token}")[0] == 200
    assert request("GET", f"/delivery/{name}/config?token={token}")[0] == 200
    for asset in ("publish.js", "publish.css", "placement.mjs", "portrait-worker.mjs"):
        assert request("GET", "/" + asset)[0] == 200
    body = json.dumps({"audio_sha256": file_hash(take), "camera": {"enabled": False}})
    assert request("POST", "/delivery/resolve", body, {})[0] == 403
    status, _, result = request("POST", "/delivery/resolve", body, headers)
    assert status == 200 and json.loads(result)["take"] == name
    assert (
        request("GET", f"/delivery/{name}/files/../../../README.md?token={token}")[0]
        == 404
    )


def test_sse_progress_and_atomic_portrait_save(studio, monkeypatch):
    from PIL import Image

    from manimext.delivery import write_upload_page

    request, server, name, _, headers = saved_publish_take(studio)
    token = server.configuration["token"]
    folder = server.deliveries.destination(name)
    Image.new("RGB", (3840, 2160), "#101020").save(folder / "thumbnail-base.png")

    def prepare(job):
        job.update(percent=42, thumbnail_ready=True, message="Test progress")
        write_upload_page(server.deliveries.plan, folder, "YouTube1_1.mp4", "script")

    monkeypatch.setattr(server.deliveries, "_prepare", prepare)
    status, _, _ = request(
        "POST", "/delivery/start", json.dumps({"take": name}), headers
    )
    assert status == 202
    status, response_headers, body = request(
        "GET", f"/delivery/{name}/events?token={token}"
    )
    assert status == 200 and response_headers["Content-Type"] == "text/event-stream"
    states = [
        json.loads(line.removeprefix("data: "))
        for line in body.decode().splitlines()
        if line.startswith("data: ")
    ]
    assert states[-1]["status"] == "ready" and states[-1]["percent"] == 100
    photo = io.BytesIO()
    Image.new("RGBA", (1920, 1080), (255, 0, 0, 180)).save(photo, format="PNG")
    placement = {"x": 0.6, "y": 0.6, "width": 0.3, "mirror": True}
    upload_headers = {**headers, "X-Thumbnail-Placement": json.dumps(placement)}
    status, _, body = request(
        "POST", f"/delivery/{name}/thumbnail", photo.getvalue(), upload_headers
    )
    assert status == 201 and json.loads(body)["width"] == 3840
    assert (
        request("GET", f"/delivery/{name}/files/thumbnail.png?token={token}")[0] == 200
    )
    assert (
        request("POST", f"/delivery/{name}/thumbnail", b"invalid", upload_headers)[0]
        == 400
    )
    _, _, page = request("GET", f"/delivery/{name}/files/UPLOAD.html?token={token}")
    assert f"thumbnail.png?token={token}".encode() in page
    _, _, result = request("GET", f"/delivery/{name}/config?token={token}")
    assert json.loads(result)["has_portrait"]
    assert json.loads(result)["placement"] == placement


def test_hosted_transcription_routes_keep_credentials_and_review_private(
    studio, monkeypatch
):
    from manimext.credentials import CredentialStore

    request, server, name, take, headers = saved_publish_take(studio)
    token = server.configuration["token"]
    asr = server.deliveries.transcription
    asr.credentials = CredentialStore(take.parent.parent)
    fake = "sk-or-v1-obviously-fake-route-credential"
    body = json.dumps({"key": fake, "remember": False})
    assert request("POST", "/delivery/credentials", body, {})[0] == 403
    status, _, result = request("POST", "/delivery/credentials", body, headers)
    assert status == 200 and json.loads(result)["configured"]
    assert fake.encode() not in result

    def prepare(job):
        folder = asr.destination(name)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "transcript-review.json").write_text('{"cues":[]}')
        job.update(status="ready", percent=100, message="Listening review ready")

    monkeypatch.setattr(asr, "_prepare", prepare)
    monkeypatch.setattr(
        asr, "quote", lambda: {"available": True, "maximum_usd": 0.00001}
    )
    for suffix in (
        "audio",
        "config",
        "transcription/quote",
        "transcription/events",
        "files/transcript-review.json",
    ):
        assert request("GET", f"/delivery/{name}/{suffix}")[0] == 403
    status, _, result = request(
        "POST", "/delivery/transcription/start", json.dumps({"take": name}), headers
    )
    assert status == 202
    status, response_headers, body = request(
        "GET", f"/delivery/{name}/transcription/events?token={token}"
    )
    assert status == 200 and response_headers["Content-Type"] == "text/event-stream"
    assert b'"status": "ready"' in body
    status, _, result = request(
        "GET", f"/delivery/{name}/files/transcript-review.json?token={token}"
    )
    assert status == 200 and json.loads(result) == {"cues": []}
    status, response_headers, result = request(
        "GET",
        f"/delivery/{name}/audio?token={token}",
        headers={"Range": "bytes=0-9"},
    )
    assert status == 206 and result == take.read_bytes()[:10]
    assert response_headers["Content-Type"] == "audio/wav"
    _, _, result = request("GET", f"/delivery/{name}/config?token={token}")
    assert fake.encode() not in result
    assert json.loads(result)["transcription"]["credentials"]["configured"]
    assert request("GET", "/transcription.mjs")[0] == 200
    _, _, result = request("POST", "/delivery/credentials/forget", "{}", headers)
    assert not json.loads(result)["configured"]
    _, _, result = request(
        "POST", "/delivery/transcription/start", json.dumps({"take": name}), headers
    )
    # Already-completed work remains downloadable after forgetting the key.
    assert json.loads(result)["status"] == "ready"


def test_speech_grant_requires_private_origin_and_returns_only_temporary_auth(
    studio, monkeypatch
):
    request, server, _, _ = studio
    monkeypatch.setattr(
        server_module.Deepgram,
        "grant",
        lambda _: {"access_token": "test-temporary-token", "expires_in": 30},
    )
    assert request("POST", "/speech/session", "{}")[0] == 403
    headers = {
        "Origin": f"http://127.0.0.1:{server.server_port}",
        "X-Studio-Token": server.configuration["token"],
    }
    status, _, body = request("POST", "/speech/session", "{}", headers)
    assert status == 200 and json.loads(body) == {
        "access_token": "test-temporary-token",
        "expires_in": 30,
    }
    assert request("GET", "/speech.mjs")[0] == 200


def test_natural_session_can_outlast_template_but_requires_valid_mapping(studio):
    request, server, plan, folder = studio
    headers = {
        "Origin": f"http://127.0.0.1:{server.server_port}",
        "X-Studio-Token": server.configuration["token"],
    }
    wav = io.BytesIO()
    with wave.open(wav, "wb") as audio:
        audio.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
        audio.writeframes(b"\0\0" * 144000)
    status, _, body = request("POST", "/take", wav.getvalue(), headers)
    assert status == 201
    take = json.loads(body)["take"]
    session = {
        "take": take,
        "duration": 3,
        "plan_sha256": plan_hash(plan),
        "camera": {"enabled": False},
    }
    assert request("POST", "/manifest", json.dumps(session), headers)[0] == 400
    assert not (folder / "takes" / (take + ".wav")).exists()
    # A failed save rolls back its incomplete WAV; retry starts a new transaction.
    status, _, body = request("POST", "/take", wav.getvalue(), headers)
    assert status == 201
    take = session["take"] = json.loads(body)["take"]
    session["timing"] = {
        "mode": "speech",
        "source_duration": 1,
        "cue_times": {"test": 0},
        "segments": [{"start": 0, "end": 3, "source_start": 0.5, "source_end": 0.5}],
    }
    assert request("POST", "/manifest", json.dumps(session), headers)[0] == 201
    saved = json.loads((folder / "takes" / (take + ".json")).read_text())
    assert saved["duration"] == 3 and saved["timing"] == session["timing"]
    session["timing"]["segments"][0]["source_end"] = 99
    assert request("POST", "/manifest", json.dumps(session), headers)[0] == 400


def test_automatic_save_cleanup_keeps_only_current_pair_and_validates_requests(studio):
    request, server, plan, folder = studio
    headers = {
        "Origin": f"http://127.0.0.1:{server.server_port}",
        "X-Studio-Token": server.configuration["token"],
    }
    recording = {
        "owner": "11111111-1111-1111-1111-111111111111",
        "generation": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "clips": [],
        "settled": True,
    }
    assert server.configuration["automatic_cleanup"]
    assert request("GET", "/retakes.mjs")[0] == 200
    assert request("POST", "/recording", json.dumps(recording), {})[0] == 403
    assert (
        request(
            "POST",
            "/recording",
            json.dumps({**recording, "clips": ["../outside"]}),
            headers,
        )[0]
        == 400
    )
    wav = io.BytesIO()
    with wave.open(wav, "wb") as audio:
        audio.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
        audio.writeframes(b"\\0\\0" * 48000)
    names = []
    for _ in range(2):
        status, _, body = request("POST", "/take", wav.getvalue(), headers)
        assert status == 201
        name = json.loads(body)["take"]
        names.append(name)
        data = {
            "take": name,
            "plan_sha256": plan_hash(plan),
            "camera": {"enabled": False},
            "recording_cleanup": recording,
        }
        status, _, body = request("POST", "/manifest", json.dumps(data), headers)
        assert status == 201
        assert json.loads(body)["cleanup"] is not None
    assert sorted(p.stem for p in (folder / "takes").glob("*.wav")) == [names[-1]]
    assert sorted(p.stem for p in (folder / "takes").glob("*.json")) == [names[-1]]
    assert not list((folder / "takes").glob("*.tmp"))
    assert server.configuration["latest_saved_take"] == names[-1]
    body = json.dumps({**recording, "action": "fresh"})
    assert request("POST", "/recording", body, headers)[0] == 200
    assert not list((folder / "takes").glob("*.wav"))
    assert not list((folder / "takes").glob("*.json"))
    assert server.configuration["latest_saved_take"] is None
