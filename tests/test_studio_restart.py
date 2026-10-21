"""Verify authenticated shutdown and real process replacement on one port."""

import http.client
import json
import socket
import subprocess
import sys
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import manimext.server as server_module
from manimext.plan import ROOT, Cue, load_plan
from manimext.production import ffmpeg
from manimext.studio_process import port_is_free, stop_running_studio


@pytest.fixture
def short_movie(tmp_path):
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
    return video


def test_shutdown_requires_origin_and_token(short_movie, tmp_path, monkeypatch):
    plan = replace(load_plan("1.1"), cues=(Cue("test", "Test", 1, "Test.", ""),))
    monkeypatch.setattr(server_module, "output_dir", lambda _: tmp_path)
    server = server_module.studio_server(plan, short_movie)
    port = server.server_port

    def run():
        try:
            server.serve_forever()
        finally:
            server.server_close()

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:

        def post(headers):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                connection.request("POST", "/shutdown", body=b"", headers=headers)
                response = connection.getresponse()
                response.read()
                return response.status
            finally:
                connection.close()

        token = server.configuration["token"]
        origin = f"http://127.0.0.1:{port}"
        assert post({}) == 403
        assert post({"Origin": origin, "X-Studio-Token": "wrong"}) == 403
        assert post({"Origin": "https://example.com", "X-Studio-Token": token}) == 403
        assert worker.is_alive()
        assert stop_running_studio(port)
        worker.join(timeout=3)
        assert not worker.is_alive() and port_is_free(port)
        assert not stop_running_studio(port)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


WORKER = """
import sys
from dataclasses import replace
from pathlib import Path
import manimext.server as server
import manimext.studio_process as processes
from manimext.plan import Cue, load_plan
folder = Path(sys.argv[3])
processes.LOCK_PATH = folder / "launch.lock"
server.STUDIO_PORT = int(sys.argv[1])
server.output_dir = lambda _: folder
plan = replace(load_plan("1.1"), cues=(Cue("test", "Test", 1, "Test.", ""),))
server.serve(plan, Path(sys.argv[2]), open_browser=False)
"""


def read_config(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
    try:
        connection.request("GET", "/config")
        response = connection.getresponse()
        assert response.status == 200
        return json.loads(response.read())
    finally:
        connection.close()


def wait_config(port, excluded=()):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            data = read_config(port)
            if data["studio_instance"] not in excluded:
                return data
        except (OSError, http.client.HTTPException, json.JSONDecodeError):
            pass
        time.sleep(0.05)
    raise AssertionError("Replacement studio did not become ready")


def test_repeated_and_simultaneous_launches_replace_the_process(short_movie, tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    processes = []

    def start():
        process = subprocess.Popen(
            [sys.executable, "-c", WORKER, str(port), str(short_movie), str(tmp_path)],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        processes.append(process)
        return process

    try:
        first = start()
        initial = wait_config(port)
        second = start()
        replacement = wait_config(port, {initial["studio_instance"]})
        assert replacement["studio_pid"] != initial["studio_pid"]
        assert first.wait(timeout=5) == 0
        assert second.poll() is None

        # Competing launches serialize; all superseded process trees exit.
        start()
        start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            live = [process for process in processes if process.poll() is None]
            if len(live) == 1 and processes[0].poll() == 0 and processes[1].poll() == 0:
                break
            time.sleep(0.05)
        assert len([process for process in processes if process.poll() is None]) == 1
        assert all(process.returncode in {0, None} for process in processes)
        # The previous process can exit just before the replacement binds.
        latest = wait_config(
            port, {initial["studio_instance"], replacement["studio_instance"]}
        )
        assert latest["studio_instance"] not in {
            initial["studio_instance"],
            replacement["studio_instance"],
        }
        assert stop_running_studio(port)
        assert all(process.wait(timeout=5) == 0 for process in processes)
        assert port_is_free(port)
    finally:
        if any(process.poll() is None for process in processes):
            try:
                stop_running_studio(port)
            except ValueError:
                pass
        for process in processes:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)


def test_unrelated_application_is_preserved():
    class OtherApplication(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            body = b'{"application": "unrelated"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), OtherApplication)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with pytest.raises(ValueError, match="another application"):
            stop_running_studio(server.server_port)
        assert worker.is_alive()
        assert read_config(server.server_port) == {"application": "unrelated"}
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)
