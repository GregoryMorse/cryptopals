"""One listening server keeps video plans, takes and export jobs independent."""

import io
import json
import threading
import wave
from contextlib import nullcontext
from http.client import HTTPConnection

import pytest

import manimext.cli as cli
import manimext.library as library_module
import manimext.studio_process as processes
from manimext.plan import ROOT
from manimext.production import ffmpeg


@pytest.fixture
def library(tmp_path, monkeypatch):
    import subprocess

    folder = tmp_path / "plans"
    folder.mkdir()
    for name in ("First", "Second"):
        (folder / (name + ".py")).write_text(
            "from dataclasses import replace\n"
            "from pathlib import Path\n"
            "from manimext.plan import Cue, load_plan\n"
            f"Path({str(tmp_path / (name + '.imported'))!r}).write_text('imported')\n"
            "PLAN = replace(load_plan('1.1'), "
            f"episode={name.lower()!r}, title={name!r}, workspace={str(tmp_path)!r}, "
            "cues=(Cue('intro','Opening',1,'Same bytes.',''),))\n",
            encoding="utf-8",
        )
    movie = tmp_path / "preview.mp4"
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
            str(movie),
        ],
        check=True,
    )
    monkeypatch.setattr(library_module, "current_video", lambda *_: movie)
    server = library_module.library_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(method, path, body=None, token=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        headers = (
            {}
            if token is None
            else {
                "Origin": f"http://127.0.0.1:{server.server_port}",
                "X-Studio-Token": token,
            }
        )
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    try:
        yield server, request, tmp_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def opened(library, name):
    server, request, _ = library
    status, _, body = request(
        "POST",
        "/plans/open",
        json.dumps({"path": "plans/" + name + ".py"}),
        server.configuration["token"],
    )
    assert status == 200, body
    url = json.loads(body)["url"]
    status, _, body = request("GET", url + "config")
    assert status == 200
    return url, json.loads(body)


def save_take(library, url, config):
    _, request, _ = library
    wav = io.BytesIO()
    with wave.open(wav, "wb") as audio:
        audio.setparams((1, 2, 48000, 0, "NONE", "not compressed"))
        audio.writeframes(b"\0\0" * 48000)
    status, _, body = request("POST", url + "take", wav.getvalue(), config["token"])
    assert status == 201
    take = json.loads(body)["take"]
    session = {
        "take": take,
        "plan_sha256": config["plan_sha256"],
        "camera": {"enabled": False},
    }
    assert (
        request("POST", url + "manifest", json.dumps(session), config["token"])[0]
        == 201
    )
    return take


def test_catalog_never_executes_plans_and_only_opens_authorized_workspace_paths(
    library,
):
    server, request, folder = library
    status, _, body = request("GET", "/plans")
    assert status == 200
    assert [entry["episode"] for entry in json.loads(body)["plans"]] == [
        "first",
        "second",
    ]
    assert not list(folder.glob("*.imported"))
    assert request("POST", "/plans/open", '{"path":"plans/First.py"}')[0] == 403
    assert (
        request(
            "POST",
            "/plans/open",
            '{"path":"../outside.py"}',
            server.configuration["token"],
        )[0]
        == 400
    )
    assert request("GET", "/")[0] == 200
    url, config = opened(library, "First")
    assert config["studio_plan_path"] == "plans/First.py"
    assert config["studio_base"] == url
    assert (folder / "First.imported").is_file()
    assert request("GET", url + "app.js")[0] == 200
    assert request("GET", url + "routing.mjs")[0] == 200
    assert f'<base href="{url}">'.encode() in request("GET", url)[2]


def test_switching_preserves_server_takes_private_tokens_and_active_export(library):
    server, request, _ = library
    socket_handle = server.socket.fileno()
    first_url, first = opened(library, "First")
    first_take = save_take(library, first_url, first)
    first_context = server.library.contexts[first_url.split("/")[2]]
    release = threading.Event()
    started = threading.Event()

    def preparing(job):
        started.set()
        assert release.wait(timeout=5)

    first_context["deliveries"]._prepare = preparing
    first_context["deliveries"].start(first_take)
    assert started.wait(timeout=2)
    try:
        second_url, second = opened(library, "Second")
        second_take = save_take(library, second_url, second)
        assert first_url != second_url and first["token"] != second["token"]
        assert server.socket.fileno() == socket_handle
        assert (
            first["studio_pid"]
            == second["studio_pid"]
            == server.configuration["studio_pid"]
        )
        assert (
            request("POST", second_url + "take", b"invalid", first["token"])[0] == 403
        )
        first_config = json.loads(request("GET", first_url + "config")[2])
        second_config = json.loads(request("GET", second_url + "config")[2])
        assert first_config["latest_saved_take"] == first_take
        assert second_config["latest_saved_take"] == second_take
        assert (
            first_context["deliveries"].job(first_take).snapshot()["status"]
            == "running"
        )
        page = request(
            "GET", first_url + "publish/" + first_take + "?token=" + first["token"]
        )
        assert page[0] == 200 and f'<base href="{first_url}">'.encode() in page[2]
        again, _ = opened(library, "First")
        assert again == first_url and len(server.library.contexts) == 2
    finally:
        release.set()


def test_start_and_studio_are_optional_plan_launchers(monkeypatch):
    calls = []
    monkeypatch.setattr(
        library_module, "serve_library", lambda *args: calls.append(args)
    )
    for name in ("start", "studio"):
        monkeypatch.setattr("sys.argv", ["manimext", name, "--no-browser"])
        cli.main()
    assert calls == [(ROOT, None, None, False)] * 2


def test_stop_does_not_load_a_plan_and_reports_already_stopped(
    tmp_path, monkeypatch, capsys
):
    calls = []
    monkeypatch.setattr(processes, "launch_lock", lambda _: nullcontext())
    monkeypatch.setattr(
        processes, "stop_running_studio", lambda **kw: calls.append(kw) or False
    )
    monkeypatch.setattr("sys.argv", ["manimext", "stop", "--workspace", str(tmp_path)])
    cli.main()
    assert calls == [{"workspace": tmp_path.resolve()}]
    assert "already stopped" in capsys.readouterr().out
