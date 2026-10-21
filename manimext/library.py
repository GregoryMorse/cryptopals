"""A single loopback studio serving independently scoped video plans."""

import ast
import hashlib
import json
import os
import re
import secrets
import threading
import uuid
from pathlib import Path
from urllib.parse import urlparse

from manimext.plan import ROOT, load_plan
from manimext.production import current_video
from manimext.server import ASSETS, STUDIO_VERSION, StudioServer, studio_routes
from manimext.studio_process import (
    APPLICATION,
    STUDIO_PORT,
    bind_studio,
    launch_lock,
    stop_running_studio,
)

SKIP = {
    ".git",
    ".venv",
    "venv",
    ".tools",
    ".codex",
    "vendor",
    "node_modules",
    "outputs",
    "build",
    "dist",
    "__pycache__",
    "legacy",
    "site-packages",
}


def discover_plans(workspace):
    """Inspect PLAN declarations without importing or executing candidate files."""
    workspace = Path(workspace).resolve()
    result = []
    for directory, folders, names in os.walk(workspace):
        relative = Path(directory).relative_to(workspace)
        folders[:] = [
            name
            for name in sorted(folders)
            if name.lower() not in SKIP
            and not name.startswith(".")
            and len(relative.parts) < 5
        ]
        for name in sorted(names):
            path = Path(directory) / name
            if (
                path.suffix != ".py"
                or path.is_symlink()
                or path.stat().st_size > 1024 * 1024
            ):
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeError, SyntaxError):
                continue
            declaration = next(
                (
                    node
                    for node in tree.body
                    if isinstance(node, (ast.Assign, ast.AnnAssign))
                    and any(
                        isinstance(target, ast.Name) and target.id == "PLAN"
                        for target in (
                            node.targets
                            if isinstance(node, ast.Assign)
                            else [node.target]
                        )
                    )
                ),
                None,
            )
            if declaration is None:
                continue
            fields = {}
            if isinstance(declaration.value, ast.Call):
                for keyword in declaration.value.keywords:
                    if keyword.arg in {
                        "title",
                        "episode",
                        "scene",
                        "source_file",
                    } and isinstance(keyword.value, ast.Constant):
                        fields[keyword.arg] = str(keyword.value.value)
            result.append(
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "title": fields.get("title", path.stem),
                    **fields,
                }
            )
    return sorted(result, key=lambda item: (item.get("episode", ""), item["path"]))


class PlanLibrary:
    def __init__(self, workspace):
        self.workspace = Path(workspace).resolve()
        self.contexts = {}
        self.lock = threading.RLock()

    def open(self, identifier, video=None):
        with self.lock:
            candidates = discover_plans(self.workspace)
            matching = [
                item for item in candidates if item.get("episode") == identifier
            ]
            if len(matching) == 1:
                identifier = matching[0]["path"]
            path = (self.workspace / identifier).resolve()
            if (
                not path.is_relative_to(self.workspace)
                or path.suffix != ".py"
                or not path.is_file()
            ):
                raise ValueError("Choose a Python video plan inside this workspace.")
            key = hashlib.sha256(str(path).encode()).hexdigest()[:20]
            if key not in self.contexts:
                plan = load_plan(str(path))
                if plan.root != self.workspace:
                    raise ValueError(
                        "This plan declares a different workspace. "
                        "Start the studio in that workspace."
                    )
                movie = (
                    Path(video).resolve() if video else current_video(plan, "preview")
                )
                prefix = "/studio/" + key + "/"
                Handler, config, deliveries = studio_routes(plan, movie, prefix=prefix)
                config["studio_plan_path"] = path.relative_to(self.workspace).as_posix()
                self.contexts[key] = {
                    "handler": Handler,
                    "configuration": config,
                    "deliveries": deliveries,
                    "path": path,
                }
            return {
                "url": "/studio/" + key + "/",
                "path": self.contexts[key]["configuration"]["studio_plan_path"],
            }

    def close(self):
        with self.lock:
            for context in self.contexts.values():
                context["deliveries"].close()


def library_server(workspace=ROOT, port=0, *, bind_and_activate=True):
    library = PlanLibrary(workspace)
    token = secrets.token_urlsafe(32)
    configuration = {
        "studio_application": APPLICATION,
        "studio_version": STUDIO_VERSION,
        "studio_workspace": str(library.workspace),
        "studio_pid": os.getpid(),
        "studio_instance": uuid.uuid4().hex,
        "token": token,
        "library": True,
    }

    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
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

        def private(self):
            return (
                self.headers.get("Origin")
                == f"http://127.0.0.1:{self.server.server_port}"
                and secrets.compare_digest(
                    self.headers.get("X-Studio-Token", "").encode(), token.encode()
                )
            )

        def dispatch(self):
            request = urlparse(self.path)
            match = re.fullmatch(r"/studio/([a-f0-9]{20})(/.*)", request.path)
            context = library.contexts.get(match[1]) if match else None
            if context is None:
                self.reply(404)
                return
            # Share the request streams and listening server, never another socket.
            scoped = object.__new__(context["handler"])
            scoped.__dict__.update(self.__dict__)
            scoped.path = match[2] + ("?" + request.query if request.query else "")
            getattr(scoped, "do_" + self.command)()
            self.close_connection = scoped.close_connection

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = urlparse(self.path).path
            if path.startswith("/studio/"):
                self.dispatch()
            elif path == "/config":
                self.reply(200, json.dumps(configuration).encode())
            elif path == "/plans":
                self.reply(
                    200,
                    json.dumps({"plans": discover_plans(library.workspace)}).encode(),
                )
            elif path in {
                "/",
                "/library.html",
                "/plan-picker.mjs",
                "/routing.mjs",
                "/studio.css",
            }:
                name = "library.html" if path == "/" else path.removeprefix("/")
                content_type = (
                    "text/javascript"
                    if name.endswith(".mjs")
                    else "text/css"
                    if name.endswith(".css")
                    else "text/html; charset=utf-8"
                )
                self.reply(200, (ASSETS / name).read_bytes(), content_type)
            else:
                self.reply(404)

        def do_POST(self):
            if self.path.startswith("/studio/"):
                self.dispatch()
                return
            if not self.private():
                self.reply(403)
                return
            if self.path == "/shutdown":
                self.reply(200, b'{"stopped":true}')
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            if self.path != "/plans/open":
                self.reply(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    raise ValueError("Invalid plan selection.")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data.get("path"), str):
                    raise ValueError("Choose a plan file.")
                opened = library.open(data["path"])
                self.reply(200, json.dumps(opened).encode())
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                ImportError,
                SyntaxError,
            ) as error:
                self.reply(400, json.dumps({"error": str(error)}).encode())

    class LibraryServer(StudioServer):
        def server_close(self):
            library.close()
            super().server_close()

    server = LibraryServer(
        ("127.0.0.1", port), Handler, bind_and_activate=bind_and_activate
    )
    server.configuration = configuration
    server.library = library
    return server


def serve_library(workspace=ROOT, initial=None, video=None, open_browser=True):
    import webbrowser

    server = library_server(workspace, STUDIO_PORT, bind_and_activate=False)
    worker = None
    try:
        opened = server.library.open(initial, video) if initial else None
        with launch_lock(server.library.workspace):
            if stop_running_studio(STUDIO_PORT, workspace=server.library.workspace):
                print("Stopped the previous narration studio.", flush=True)
            bind_studio(server)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
        url = f"http://127.0.0.1:{STUDIO_PORT}" + (opened["url"] if opened else "/")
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
