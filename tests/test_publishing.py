"""Verify real 4K exports, caption coverage and native portrait composition."""

import io
import json
import subprocess
import sys
import threading
import time
from dataclasses import replace

import av
import pytest
from PIL import Image

import manimext.publishing as publishing
from manimext.captions import script_srt
from manimext.jobs import ExportCancelled, ProcessRunner
from manimext.plan import Cue, load_plan
from manimext.portrait import compose_thumbnail, placement
from manimext.production import ffmpeg, file_hash, plan_hash
from manimext.transcript import read_srt


def test_script_srt_preserves_every_word_and_timeline(tmp_path):
    plan = load_plan("1.1")
    captions = script_srt(plan, tmp_path / "script.srt")
    entries = read_srt(captions)
    assert (
        " ".join(entry["text"] for entry in entries).split()
        == " ".join(cue.narration for cue in plan.cues).split()
    )
    assert entries[0]["start"] == 0
    assert entries[-1]["end"] == plan.duration
    for first, second in zip(entries, entries[1:], strict=False):
        assert first["start"] < first["end"] <= second["start"] + 0.001
    for block in captions.read_text(encoding="utf-8").strip().split("\n\n"):
        lines = block.splitlines()[2:]
        assert len(lines) <= 2
        assert all(len(line) <= 42 for line in lines)


@pytest.mark.parametrize(
    "change",
    [
        {"x": -1},
        {"y": 0.9},
        {"width": float("nan")},
        {"width": 0.01},
        {"width": True},
        {"mirror": "yes"},
    ],
)
def test_placement_rejects_invalid_bounds(change):
    with pytest.raises(ValueError):
        placement({"x": 0.6, "y": 0.6, "width": 0.3, "mirror": False, **change})


def test_native_alpha_portrait_composition_and_mirroring(tmp_path):
    base = Image.new("RGB", (3840, 2160), "#101020")
    base.save(tmp_path / "thumbnail-base.png")
    photo = Image.new("RGBA", (1920, 1080), (0, 0, 0, 0))
    photo.paste((255, 0, 0, 255), (0, 0, 960, 1080))
    buffer = io.BytesIO()
    photo.save(buffer, format="PNG")
    result = compose_thumbnail(
        tmp_path,
        buffer.getvalue(),
        {
            "x": 0.6,
            "y": 0.6,
            "width": 0.3,
            "mirror": True,
        },
    )
    assert (result["width"], result["height"]) == (3840, 2160)
    with Image.open(tmp_path / "thumbnail.png") as image:
        assert image.getpixel((2350, 1350)) == (16, 16, 32)
        assert image.getpixel((3350, 1350)) == (255, 0, 0)
    with Image.open(tmp_path / "portrait.png") as image:
        assert image.size == (1920, 1080) and image.mode == "RGBA"
    assert json.loads((tmp_path / "thumbnail-layout.json").read_text())["mirror"]


def test_runner_cancellation_stops_the_owned_process():
    runner = ProcessRunner()
    caught = []

    def run():
        try:
            runner.run(
                [sys.executable, "-c", "import time; time.sleep(20)"], check=True
            )
        except ExportCancelled:
            caught.append(True)

    thread = threading.Thread(target=run)
    thread.start()
    deadline = time.monotonic() + 5
    while not hasattr(runner, "process") and time.monotonic() < deadline:
        time.sleep(0.01)
    assert hasattr(runner, "process")
    runner.cancelled.set()
    thread.join(timeout=4)
    assert not thread.is_alive() and caught
    assert runner.process.poll() is not None


@pytest.mark.parametrize("stem", ["YouTube1_1", "IndependentFilm"])
def test_real_4k_job_embeds_script_captions_and_reuses_package(
    tmp_path, monkeypatch, stem
):
    plan = replace(
        load_plan("1.1"),
        artifact_stem=stem,
        cues=(Cue("one", "Opening", 0.5, "Same bytes, new alphabet.", ""),),
    )
    video = tmp_path / "master.mp4"
    subprocess.run(
        [
            ffmpeg(),
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=3840x2160:r=30:d=0.5",
            "-an",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            str(video),
        ],
        check=True,
    )
    monkeypatch.setattr(publishing, "current_video", lambda *_: video)
    name = "20261005T000000Z-abcdef12"
    takes = tmp_path / "takes"
    takes.mkdir()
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
            "sine=frequency=440:sample_rate=48000:duration=0.5",
            "-c:a",
            "pcm_s16le",
            str(take),
        ],
        check=True,
    )
    manifest = {
        "plan_sha256": plan_hash(plan),
        "audio_sha256": file_hash(take),
        "coverage_seconds": 0.5,
        "largest_gap_seconds": 0,
        "camera": {"enabled": False},
    }
    take.with_suffix(".json").write_text(json.dumps(manifest))
    Image.new("RGB", (3840, 2160), "#101020").save(tmp_path / (stem + "-thumbnail.png"))
    manager = publishing.DeliveryJobs(plan, tmp_path)
    try:
        manager.start(name)
        job = manager.job(name)
        deadline = time.monotonic() + 30
        state = job.snapshot()
        while state["status"] not in {"ready", "error"} and time.monotonic() < deadline:
            state = job.snapshot(state["version"])
        assert state["status"] == "ready", state
        folder = manager.destination(name)
        with av.open(str(folder / (stem + ".mp4"))) as movie:
            assert len(movie.streams.subtitles) == 1
            assert movie.streams.video[0].width == 3840
            assert movie.streams.audio[0].sample_rate == 48000
        assert "script-derived" in (folder / "UPLOAD.html").read_text(encoding="utf-8")
        assert not (folder / "transcript-review.json").exists()
        first_hash = file_hash(folder / (stem + ".mp4"))
    finally:
        manager.close()
    monkeypatch.setattr(
        publishing,
        "finish",
        lambda *_a, **_k: pytest.fail("Re-encoded completed package"),
    )
    manager = publishing.DeliveryJobs(plan, tmp_path)
    try:
        manager.start(name)
        job = manager.job(name)
        state = job.snapshot()
        while state["status"] not in {"ready", "error"}:
            state = job.snapshot(state["version"])
        assert state["status"] == "ready", state
        assert file_hash(folder / (stem + ".mp4")) == first_hash
        assert manager.resolve(manifest["audio_sha256"], manifest["camera"]) == name
        assert manager.resolve(manifest["audio_sha256"], {"enabled": True}) is None
    finally:
        manager.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process tree ownership")
def test_cancellation_releases_owned_windows_descendants(tmp_path):
    import ctypes
    from ctypes import wintypes

    runner = ProcessRunner()
    marker = tmp_path / "child-pid.txt"
    code = (
        "import subprocess,sys,time; from pathlib import Path; "
        "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)']); "
        f"Path({str(marker)!r}).write_text(str(child.pid)); time.sleep(20)"
    )
    caught = []

    def run():
        try:
            runner.run([sys.executable, "-c", code], check=True)
        except ExportCancelled:
            caught.append(True)

    thread = threading.Thread(target=run)
    thread.start()
    deadline = time.monotonic() + 5
    while not marker.is_file() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert marker.is_file()
    pid = int(marker.read_text())
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x100000, False, pid)
    try:
        runner.cancelled.set()
        thread.join(timeout=4)
        assert not thread.is_alive() and caught
        assert not handle or kernel.WaitForSingleObject(handle, 1000) == 0
    finally:
        if handle:
            kernel.CloseHandle(handle)
