"""Serialize launches and stop the existing studio on its fixed local origin."""

import errno
import http.client
import json
import os
import socket
import time
from contextlib import contextmanager
from pathlib import Path

from manimext.plan import ROOT

APPLICATION = "manimext-studio"
STUDIO_PORT = 8765
LOCK_PATH = ROOT / "outputs" / "studio-launch.lock"


@contextmanager
def launch_lock(workspace=None):
    """OS-managed locks release even if a launcher crashes."""
    path = (
        Path(workspace) / "outputs" / "studio-launch.lock" if workspace else LOCK_PATH
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        if not handle.tell():
            handle.write(b"\0")
            handle.flush()
        if os.name == "nt":
            import msvcrt

            def lock():
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)

            def unlock():
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            def lock():
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            def unlock():
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

        deadline = time.monotonic() + 15
        while True:
            try:
                lock()
                break
            except OSError as error:
                if time.monotonic() >= deadline:
                    raise ValueError(
                        "Another studio launch is still in progress."
                    ) from error
                time.sleep(0.05)
        try:
            yield
        finally:
            unlock()


def port_is_free(port):
    # A closed Windows loopback port may time out instead of refusing connect.
    # Test binding directly, using the same socket policy as StudioServer.
    with socket.socket() as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
            return True
        except OSError as error:
            if error.errno in {errno.EADDRINUSE, 10048, errno.EACCES, 10013}:
                return False
            raise


def stop_running_studio(port=STUDIO_PORT, workspace=None):
    """Authenticate an orderly shutdown; never stop an unrelated listener."""
    if port_is_free(port):
        return False
    url = f"http://127.0.0.1:{port}"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        try:
            connection.connect()
        except ConnectionRefusedError:
            return False
        connection.request("GET", "/config")
        response = connection.getresponse()
        data = json.loads(response.read(1024 * 1024))
        if (
            response.status != 200
            or data.get("studio_application") not in {APPLICATION, "cryptopals-studio"}
            or Path(data.get("studio_workspace", "")).resolve()
            != Path(workspace or ROOT).resolve()
            or not isinstance(data.get("token"), str)
        ):
            raise ValueError(
                f"{url} is occupied by another application or an older studio. "
                "Stop that process before launching the studio."
            )
        connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        connection.request(
            "POST",
            "/shutdown",
            body=b"",
            headers={"Origin": url, "X-Studio-Token": data["token"]},
        )
        response = connection.getresponse()
        response.read()
        if response.status != 200:
            raise ValueError(f"The current studio at {url} could not be stopped.")
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot restart the studio at {url}: {error}") from error
    finally:
        connection.close()

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if port_is_free(port):
            return True
        time.sleep(0.05)
    raise ValueError(f"The current studio has not released {url} yet.")


def bind_studio(server):
    """Allow a brief socket cleanup delay after a graceful restart."""
    deadline = time.monotonic() + 5
    while True:
        try:
            server.server_bind()
            server.server_activate()
            return
        except OSError as error:
            if (
                error.errno not in {errno.EADDRINUSE, 10048}
                or time.monotonic() >= deadline
            ):
                raise ValueError(
                    f"Studio port {STUDIO_PORT} is unavailable."
                ) from error
            time.sleep(0.05)
