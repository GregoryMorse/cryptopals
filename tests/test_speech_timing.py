"""Speech-clock takes retain the voice and camera while the template holds."""

import io
import json
from dataclasses import replace

import av
import pytest

import manimext.publishing as publishing
from manimext.credentials import CredentialStore, dotenv_value
from manimext.deepgram import Deepgram
from manimext.plan import Cue, load_plan
from manimext.production import ffmpeg, file_hash, plan_hash
from manimext.timing import (
    refine_timing,
    speech_beats,
    take_duration,
    timed_cues,
    validate_timing,
)


def test_dotenv_is_literal_local_and_never_returned(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    key = "sk-or-v1-obviously-fake-dotenv-test"
    (tmp_path / ".env").write_text(
        'export OPENROUTER_API_KEY="' + key + '" # local only\n'
    )
    store = CredentialStore(tmp_path)
    assert store.key() == key and store.status()["storage"] == ".env"
    assert key not in json.dumps(store.status())
    store.forget()
    assert not store.status()["configured"]
    assert key in (tmp_path / ".env").read_text()
    assert dotenv_value(tmp_path, "UNSET") is None


def test_deepgram_only_grants_temporary_tokens(tmp_path, monkeypatch):
    monkeypatch.delenv("DEEPGRAM_API_KEY", raising=False)
    (tmp_path / ".env").write_text("DEEPGRAM_API_KEY=not-a-real-test-key\n")
    requests = []

    def opener(request, timeout):
        requests.append(request)
        return io.BytesIO(b'{"access_token":"short-lived-token","expires_in":30}')

    result = Deepgram(tmp_path, opener).grant()
    assert result == {"access_token": "short-lived-token", "expires_in": 30}
    assert "not-a-real-test-key" not in json.dumps(result)
    assert requests[0].get_header("Authorization") == "Token not-a-real-test-key"


def natural_fixture():
    plan = replace(
        load_plan("1.1"),
        cues=(
            Cue("one", "Red", 0.5, "Same bytes.", ""),
            Cue("two", "Green", 0.5, "New alphabet.", ""),
        ),
    )
    timing = {
        "mode": "speech",
        "source_duration": 1,
        "cue_times": {"one": 0, "two": 1.5},
        "segments": [
            {"start": 0, "end": 0.4, "source_start": 0, "source_end": 0.4},
            {"start": 0.4, "end": 1.5, "source_start": 0.4, "source_end": 0.4},
            {"start": 1.5, "end": 1.9, "source_start": 0.5, "source_end": 0.9},
            {"start": 1.9, "end": 3, "source_start": 0.9, "source_end": 0.9},
        ],
    }
    return plan, {"duration": 3, "timing": timing}


@pytest.mark.parametrize(
    "bad",
    [
        {"start": 0.5},
        {"end": -1},
        {"source_end": 99},
        {"source_start": float("nan")},
    ],
)
def test_invalid_natural_timing_is_rejected(bad):
    plan, manifest = natural_fixture()
    manifest["timing"]["segments"][0].update(bad)
    with pytest.raises(ValueError):
        validate_timing(plan, manifest, 3)


def test_spoken_chapters_use_audio_time_and_grace_is_bounded():
    plan, manifest = natural_fixture()
    assert take_duration(plan, manifest, 3) == 3
    assert timed_cues(plan, manifest)[1]["start"] == 1.5
    assert timed_cues(plan, manifest)[1]["end"] == 3
    assert take_duration(plan, {"duration": 2}, 2) == 2
    with pytest.raises(ValueError):
        take_duration(plan, {"duration": 2.2}, 2.2)


def test_every_authored_trigger_exists_and_is_ordered():
    plan = load_plan("1.2")
    beats = speech_beats(plan)
    assert len(beats) >= 70
    assert [beat["word"] for beat in beats] == sorted(beat["word"] for beat in beats)
    assert all(
        beat["source_start"] < beat["source_end"] < plan.duration for beat in beats
    )


def test_final_alignment_requires_word_times_and_does_not_rewrite_audio():
    plan, manifest = natural_fixture()
    manifest["timing"]["events"] = [
        {"key": "one:0", "word": 0, "time": 0.3},
        {"key": "two:0", "word": 2, "time": 1.8},
    ]
    retained = refine_timing(
        plan, manifest, [{"text": "Same bytes. New alphabet.", "words": []}]
    )
    assert "no word timestamps" in retained["timing"]["alignment"]
    refined = refine_timing(
        plan,
        manifest,
        [
            {
                "words": [
                    {"text": "Same", "start": 0.1},
                    {"text": "bytes.", "start": 0.3},
                    {"text": "New", "start": 1.5},
                    {"text": "alphabet.", "start": 1.8},
                ],
            }
        ],
    )
    assert refined["duration"] == manifest["duration"]
    assert refined["timing"]["cue_times"]["two"] == pytest.approx(1.42)
    assert "Whisper word timestamps" in refined["timing"]["alignment"]


@pytest.mark.parametrize("webcam", [False, True])
def test_real_4k_export_holds_visuals_until_the_recorded_voice_finishes(
    tmp_path, monkeypatch, webcam
):
    import subprocess

    from PIL import Image

    plan, manifest = natural_fixture()
    # Audio timestamps need not fall on video frame boundaries.
    manifest["timing"]["cue_times"]["two"] = 1.513
    for segment in manifest["timing"]["segments"]:
        if segment["start"] == 0.4:
            segment["start"] = 0.413
        if segment["end"] == 0.4:
            segment["end"] = 0.413
        if segment["start"] == 1.5:
            segment["start"] = 1.513
        if segment["end"] == 1.5:
            segment["end"] = 1.513
    master = tmp_path / "master.mp4"
    # Two distinct pages let us verify that the chapter switch follows the audio clock.
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=3840x2160:r=30:d=0.5",
            "-f",
            "lavfi",
            "-i",
            "color=c=0x00ff00:s=3840x2160:r=30:d=0.5",
            "-filter_complex",
            "[0:v][1:v]concat=n=2:v=1:a=0[v]",
            "-map",
            "[v]",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            str(master),
        ],
        check=True,
    )
    takes = tmp_path / "takes"
    takes.mkdir()
    name = "20261006T000000Z-abcdef12"
    take = takes / (name + ".wav")
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=48000:duration=3",
            "-c:a",
            "pcm_s16le",
            str(take),
        ],
        check=True,
    )
    manifest.update(
        plan_sha256=plan_hash(plan),
        audio_sha256=file_hash(take),
        coverage_seconds=3,
        largest_gap_seconds=0,
        camera={"enabled": False},
    )
    if webcam:
        camera_path = takes / ("camera-" + "a" * 32 + ".webm")
        subprocess.run(
            [
                ffmpeg(),
                "-y",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=0x00ff00:s=160x90:r=30:d=3",
                "-vf",
                "drawbox=x=40:y=20:w=80:h=50:color=blue:t=fill",
                "-an",
                "-c:v",
                "libvpx-vp9",
                "-deadline",
                "realtime",
                "-cpu-used",
                "8",
                str(camera_path),
            ],
            check=True,
        )
        manifest["camera"] = {
            "enabled": True,
            "corner": "bottom-right",
            "clips": [
                {
                    "file": camera_path.name,
                    "sha256": file_hash(camera_path),
                    "media_start": 0,
                    "media_end": 3,
                    "source_in": 0,
                    "matte": {"type": "chroma_key", "color": "#00ff00"},
                }
            ],
        }
        manifest["timing"]["align_with_whisper"] = True
    take.with_suffix(".json").write_text(json.dumps(manifest))
    Image.new("RGB", (3840, 2160), "blue").save(
        tmp_path / plan.artifacts["thumbnail_source"]
    )
    monkeypatch.setattr(publishing, "current_video", lambda *_: master)
    manager = publishing.DeliveryJobs(plan, tmp_path)

    class TimestampClient:
        calls = 0

        def quote(self, duration):
            return {"available": False, "seconds": duration}

        def transcribe(self, audio, key):
            assert key == "sk-or-v1-fake-alignment-fixture" and audio.startswith(
                b"fLaC"
            )
            self.calls += 1
            offset = 0 if self.calls == 1 else 0.513
            rows = [("Same", 0.1), ("bytes.", 0.3), ("New", 1.5), ("alphabet.", 1.8)]
            return {
                "text": "Same bytes. New alphabet.",
                "words": [
                    {
                        "word": text,
                        "start": start - offset,
                        "end": start - offset + 0.08,
                    }
                    for text, start in rows
                    if start >= offset
                ],
                "usage": {"cost": 0.00001},
            }

    client = TimestampClient()
    if webcam:
        manager.transcription.credentials = CredentialStore(tmp_path)
        manager.transcription.credentials.configure("sk-or-v1-fake-alignment-fixture")
        manager.transcription.client = client
    try:
        manager.start(name)
        job = manager.job(name)
        state = job.snapshot()
        while state["status"] not in {"ready", "error"}:
            state = job.snapshot(state["version"])
        assert state["status"] == "ready", state
        target = manager.destination(name) / plan.artifacts["video"]
        with av.open(str(target)) as film:
            assert abs(film.duration / av.time_base - 3) < 0.05
            frames = list(film.decode(video=0))
            assert len(frames) == 90
            for index in (0, 29, 40):
                pixel = frames[index].to_ndarray(format="rgb24")[100, 100]
                assert pixel[0] > pixel[1] + 100
            for index in (50, 75, 89):
                pixel = frames[index].to_ndarray(format="rgb24")[100, 100]
                assert pixel[1] > pixel[0] + 100
            if webcam:
                # The cutout remains present after the one-second template has ended.
                face = frames[-1].to_ndarray(format="rgb24")[1900, 3400]
                assert face[2] > face[0] + 100 and face[2] > face[1] + 100
                assert client.calls == 2
                final_timing = json.loads(
                    (manager.destination(name) / "timing-final.json").read_text()
                )
                assert final_timing["cue_times"]["two"] == pytest.approx(1.42)
        fields = json.loads(
            (manager.destination(name) / "upload-fields.json").read_text()
        )
        assert "00:01 Green" in fields["description"]
        report = json.loads((manager.destination(name) / "delivery.json").read_text())
        assert report["timing_sha256"]
    finally:
        manager.close()


def test_short_animation_template_has_a_valid_default_entrance():
    plan = replace(load_plan("1.1"), cues=(Cue("tiny", "Tiny", 0.2, "Hello.", ""),))
    beat = speech_beats(plan)[0]
    assert 0 < beat["source_end"] < 0.2


def test_final_alignment_accepts_spoken_technical_terms_and_digits():
    plan, manifest = natural_fixture()
    plan = replace(
        plan,
        cues=(
            Cue("one", "One", 0.5, "C sharp uses exclusive or.", ""),
            Cue("two", "Two", 0.5, "Lean four agrees. Zero one zero.", ""),
        ),
    )
    words = [
        ("C#", 0.1),
        ("uses", 0.3),
        ("XOR", 0.5),
        ("Lean4", 1.5),
        ("agrees.", 1.7),
        ("010", 2),
    ]
    refined = refine_timing(
        plan, manifest, [{"words": [{"text": text, "start": at} for text, at in words]}]
    )
    assert refined["timing"]["cue_times"]["two"] == pytest.approx(1.42)
    assert "Whisper word timestamps" in refined["timing"]["alignment"]
