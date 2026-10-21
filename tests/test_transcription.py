"""Hosted ASR uses only bounded audio, preserves paid chunks, and keeps keys private."""

import base64
import io
import json
import os
import threading
import wave
from dataclasses import replace
from urllib.error import HTTPError

import av
import pytest

from manimext.credentials import CredentialStore
from manimext.openrouter import API, MODEL, NoRedirect, OpenRouter, normalize
from manimext.plan import Cue, load_plan
from manimext.production import file_hash, plan_hash
from manimext.publishing import DeliveryJobs
from manimext.transcript import read_srt, words
from manimext.transcription import CHUNK_SECONDS, caption_blocks, chunk_ranges

FAKE_KEY = "sk-or-v1-obviously-fake-test-credential"
TAKE = "20261006T000000Z-abcdef12"


def response(data):
    return io.BytesIO(json.dumps(data).encode())


def test_official_stt_payload_never_prompts_with_the_script():
    requests = []

    def open_request(request, timeout):
        requests.append((request, timeout))
        return response({"text": "Actual speech.", "usage": {"cost": 0.000001}})

    result = OpenRouter(open_request).transcribe(b"fLaC-fake-test-bytes", FAKE_KEY)
    request, timeout = requests[0]
    payload = json.loads(request.data)
    assert request.full_url == API + "/audio/transcriptions"
    assert request.get_header("Authorization") == "Bearer " + FAKE_KEY
    assert payload["model"] == MODEL
    assert base64.b64decode(payload["input_audio"]["data"]) == b"fLaC-fake-test-bytes"
    assert payload["input_audio"]["format"] == "flac"
    assert payload["timestamp_granularities"] == ["segment", "word"]
    assert "prompt" not in payload and "messages" not in payload
    assert "provider" not in payload  # STT does not honor provider routing controls.
    assert timeout == 75 and result["usage"]["cost"] == 0.000001


@pytest.mark.parametrize(
    "code, detail, fallback",
    [
        (400, "response_format verbose_json is not supported", True),
        (400, "bad audio", False),
        (401, FAKE_KEY, False),
        (402, "insufficient credit", False),
        (429, "rate limit", False),
        (503, FAKE_KEY, False),
    ],
)
def test_format_fallback_is_narrow_and_errors_never_expose_secrets(
    code, detail, fallback
):
    calls = []

    def opener(request, timeout):
        calls.append(json.loads(request.data))
        if len(calls) == 1:
            raise HTTPError(
                request.full_url, code, "failed", {}, io.BytesIO(detail.encode())
            )
        return response({"text": "Recognized.", "usage": {"cost": 0.0001}})

    client = OpenRouter(opener)
    if fallback:
        assert client.transcribe(b"audio", FAKE_KEY)["text"] == "Recognized."
        assert calls[1]["response_format"] == "json"
        assert "timestamp_granularities" not in calls[1]
    else:
        with pytest.raises(ValueError) as failure:
            client.transcribe(b"audio", FAKE_KEY)
        assert FAKE_KEY not in str(failure.value)
        assert len(calls) == 1


def test_timeout_is_not_automatically_retried():
    calls = []

    def opener(request, timeout):
        calls.append(request)
        raise TimeoutError(FAKE_KEY)

    with pytest.raises(ValueError, match="may have been billed") as failure:
        OpenRouter(opener).transcribe(b"audio", FAKE_KEY)
    assert len(calls) == 1 and FAKE_KEY not in str(failure.value)


def test_redirect_does_not_forward_the_bearer_key():
    assert (
        NoRedirect().redirect_request(
            None, None, 302, "", {}, "https://elsewhere.invalid"
        )
        is None
    )


def test_live_pricing_shape_and_fallback_are_honest():
    data = {
        "data": {
            "architecture": {"output_modalities": ["transcription"]},
            "endpoints": [
                {"pricing": {"prompt": "0.00000333"}},
                {"pricing": {"prompt": "0.0000111111111111"}},
            ],
        }
    }
    quote = OpenRouter(lambda *_a, **_k: response(data)).quote(600)
    assert quote["minimum_usd"] == pytest.approx(0.001998)
    assert quote["maximum_usd"] == pytest.approx(0.00666666666666)
    unavailable = OpenRouter(lambda *_a, **_k: response({})).quote(600)
    assert not unavailable["available"]
    assert "maximum_usd" not in unavailable


def test_timestamps_are_absolute_and_invalid_provider_values_are_discarded():
    result = normalize(
        {
            "text": "Hello world.",
            "words": [
                {"word": "Hello", "start": 0.2, "end": 0.8},
                {"word": "world.", "start": 1, "end": 1.5},
                {"word": "bad", "start": float("nan"), "end": 1},
                {"word": "outside", "start": 99, "end": 100},
            ],
            "usage": {"cost": "0.000012"},
        },
        12,
        14,
    )
    assert result["words"][0]["start"] == 12.2
    assert result["words"][-1]["end"] == 13.5
    assert len(result["words"]) == 2
    assert result["cost_usd"] == 0.000012
    assert result["timing_source"] == "provider words"


def test_fallback_captions_preserve_recognized_text_with_readable_lines():
    text = " ".join(
        ["Recognized speech must stay independent from the narration script."] * 8
    )
    chunk = normalize({"text": text}, 10, 70)
    blocks = caption_blocks([chunk])
    assert " ".join(block["text"] for block in blocks).split() == text.split()
    assert blocks[0]["start"] == 10 and blocks[-1]["end"] == 70
    assert all(
        len(line) <= 42 for block in blocks for line in block["text"].splitlines()
    )
    assert all(len(block["text"].splitlines()) <= 2 for block in blocks)
    assert chunk["timing_source"] == "estimated within audio chunk"


def test_curly_apostrophes_match_straight_apostrophes():
    assert words("It's your choice.") == words("It\u2019s your choice.")


def test_chunks_cover_every_frame_and_never_exceed_the_upload_window():
    plan = replace(load_plan("1.2"), cues=(Cue("long", "Long", 231, "Narration.", ""),))
    chunks = chunk_ranges(plan)
    assert chunks[0]["start"] == 0 and chunks[-1]["end"] == 231
    for index, chunk in enumerate(chunks):
        assert 0 < chunk["end"] - chunk["start"] <= CHUNK_SECONDS
        if index:
            assert chunks[index - 1]["end"] == chunk["start"]


def test_session_and_environment_credentials_are_never_returned(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    store = CredentialStore(tmp_path)
    assert not store.status()["configured"]
    store.configure(FAKE_KEY, False)
    assert store.key() == FAKE_KEY and store.status()["storage"] == "session"
    assert not store.path.exists()
    assert FAKE_KEY not in json.dumps(store.status())
    store.forget()
    monkeypatch.setenv("OPENROUTER_API_KEY", FAKE_KEY)
    assert not store.status()[
        "configured"
    ]  # Forget disables inherited fallback this session.
    other = CredentialStore(tmp_path)
    assert other.key() == FAKE_KEY and other.status()["storage"] == "environment"


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI")
def test_remembered_key_is_encrypted_and_survives_backend_restart(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    store = CredentialStore(tmp_path)
    assert store.configure(FAKE_KEY, True)["storage"] == "Windows account encryption"
    assert FAKE_KEY.encode() not in store.path.read_bytes()
    restarted = CredentialStore(tmp_path)
    assert restarted.key() == FAKE_KEY
    assert FAKE_KEY not in json.dumps(restarted.status())
    restarted.forget()
    assert not store.path.exists()


class FakeClient:
    def __init__(self):
        self.calls = 0
        self.successes = 0
        self.fail_call = None
        self.started = None
        self.release = None

    def quote(self, duration):
        return {
            "available": True,
            "seconds": duration,
            "minimum_usd": 0.00001,
            "maximum_usd": 0.00002,
        }

    def transcribe(self, audio, key):
        assert key == FAKE_KEY and audio.startswith(b"fLaC")
        assert len(audio) < 100000
        with av.open(io.BytesIO(audio)) as media:
            assert media.streams.audio[0].sample_rate == 16000
            assert len(media.streams.audio[0].layout.channels) == 1
        self.calls += 1
        if self.started:
            self.started.set()
            assert self.release.wait(timeout=5)
        if self.calls == self.fail_call:
            raise ValueError("Simulated network failure")
        text = ["Same bytes.", "New alphabet."][self.successes % 2]
        self.successes += 1
        return {"text": text, "usage": {"cost": 0.00001}}


def manager_fixture(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    plan = replace(
        load_plan("1.1"),
        cues=(
            Cue("one", "First", 0.6, "Same bytes.", ""),
            Cue("two", "Second", 0.6, "New alphabet.", ""),
        ),
    )
    takes = tmp_path / "takes"
    takes.mkdir()
    take = takes / (TAKE + ".wav")
    with wave.open(str(take), "wb") as audio:
        audio.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
        audio.writeframes(b"\0\0" * 57600)
    take.with_suffix(".json").write_text(
        json.dumps(
            {
                "plan_sha256": plan_hash(plan),
                "audio_sha256": file_hash(take),
                "coverage_seconds": 1.2,
                "largest_gap_seconds": 0,
            }
        )
    )
    manager = DeliveryJobs(plan, tmp_path)
    manager.transcription.credentials = CredentialStore(tmp_path)
    manager.transcription.credentials.configure(FAKE_KEY, False)
    manager.transcription.client = FakeClient()
    return manager, take


def settled(manager):
    job = manager.transcription.job(TAKE)
    state = job.snapshot()
    for _ in range(10):
        if state["status"] in {"ready", "error", "cancelled"}:
            return state
        state = job.snapshot(state["version"])
    pytest.fail("Transcription never settled")


def test_real_ffmpeg_audio_review_cache_and_published_delivery_are_independent(
    tmp_path, monkeypatch
):
    manager, take = manager_fixture(tmp_path, monkeypatch)
    try:
        delivery = manager.destination(TAKE)
        sentinel = delivery / "already-published.mp4"
        sentinel.write_bytes(b"Published artifact must not be touched")
        before = file_hash(sentinel)
        manager.transcription.start(TAKE)
        state = settled(manager)
        assert state["status"] == "ready", state
        assert state["reported_cost_usd"] == 0.00002
        folder = manager.transcription.destination(TAKE)
        report = json.loads((folder / "transcript-review.json").read_text())
        assert report["flagged_cues"] == 0 and report["audio_sha256"] == file_hash(take)
        assert [cue["transcript"] for cue in report["cues"]] == [
            "Same bytes.",
            "New alphabet.",
        ]
        assert len(read_srt(folder / "recognized.en.srt")) == 2
        assert file_hash(sentinel) == before
        assert FAKE_KEY not in json.dumps(manager.configuration(TAKE))
        assert all(FAKE_KEY not in path.read_text() for path in folder.rglob("*.json"))
        # Re-running preparation restores every paid chunk; no second API request.
        manager.transcription._prepare(manager.transcription.job(TAKE))
        assert manager.transcription.client.calls == 2
        assert not list(folder.glob("audio-*"))
    finally:
        manager.close()


def test_resume_only_resends_unfinished_chunks(tmp_path, monkeypatch):
    manager, _ = manager_fixture(tmp_path, monkeypatch)
    try:
        manager.transcription.client.fail_call = 2
        manager.transcription.start(TAKE)
        assert settled(manager)["status"] == "error"
        manager.transcription.client.fail_call = None
        manager.transcription.start(TAKE)
        assert settled(manager)["status"] == "ready"
        assert manager.transcription.client.calls == 3
        assert manager.transcription.client.successes == 2
    finally:
        manager.close()


def test_cancellation_caches_inflight_response_without_starting_next_chunk(
    tmp_path, monkeypatch
):
    manager, _ = manager_fixture(tmp_path, monkeypatch)
    client = manager.transcription.client
    client.started, client.release = threading.Event(), threading.Event()
    try:
        manager.transcription.start(TAKE)
        assert client.started.wait(timeout=5)
        manager.transcription.cancel(TAKE)
        client.release.set()
        assert settled(manager)["status"] == "cancelled"
        folder = manager.transcription.destination(TAKE)
        assert len(list((folder / "chunks").glob("*.json"))) == 1
        assert client.calls == 1
        client.started = None
        manager.transcription.start(TAKE)
        assert settled(manager)["status"] == "ready"
        assert client.calls == 2
    finally:
        client.release.set()
        manager.close()


def test_changed_wav_is_rejected_before_audio_upload(tmp_path, monkeypatch):
    manager, take = manager_fixture(tmp_path, monkeypatch)
    try:
        with take.open("ab") as audio:
            audio.write(b"changed")
        manager.transcription.start(TAKE)
        state = settled(manager)
        assert state["status"] == "error"
        assert "WAV differs" in state["message"]
        assert manager.transcription.client.calls == 0
    finally:
        manager.close()
