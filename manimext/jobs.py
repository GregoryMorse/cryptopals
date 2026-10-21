"""Cancellable child processes with FFmpeg progress, owned by the studio."""

import os
import queue
import subprocess
import tempfile
import threading
import time


class ExportCancelled(Exception):
    pass


class ProcessRunner:
    def __init__(self, cancelled=None):
        self.cancelled = cancelled or threading.Event()

    def run(
        self,
        command,
        *,
        check=False,
        capture_output=False,
        text=False,
        on_time=None,
        **kwargs,
    ):
        if self.cancelled.is_set():
            raise ExportCancelled("Export cancelled")
        if on_time:
            command = [
                command[0],
                "-nostats",
                "-stats_period",
                "0.5",
                "-progress",
                "pipe:1",
                *command[1:],
            ]
        if os.name == "nt":
            kwargs.setdefault("creationflags", subprocess.CREATE_NO_WINDOW)
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE
                if capture_output or on_time
                else subprocess.DEVNULL,
                stderr=errors,
                **kwargs,
            )
            self.process = process
            owned_job = _windows_job(process) if os.name == "nt" else None
            output = b""
            try:
                if on_time:
                    lines = queue.Queue()

                    def read():
                        for line in process.stdout:
                            lines.put(line)

                    reader = threading.Thread(target=read, daemon=True)
                    reader.start()
                    while process.poll() is None:
                        self._check(process)
                        self._progress(lines, on_time)
                        time.sleep(0.05)
                    reader.join(timeout=1)
                    self._progress(lines, on_time)
                else:
                    while True:
                        self._check(process)
                        try:
                            output, _ = process.communicate(timeout=0.1)
                            output = output or b""
                            break
                        except subprocess.TimeoutExpired:
                            continue
            finally:
                if process.poll() is None:
                    if owned_job is not None:
                        # Closing the job terminates its process tree.
                        owned_job.close()
                    elif os.name == "nt":
                        try:
                            subprocess.run(
                                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW,
                                check=False,
                                timeout=1,
                            )
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                        if process.poll() is None:
                            process.kill()
                    else:
                        process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                if owned_job is not None:
                    owned_job.close()
                if process.stdout:
                    process.stdout.close()
            self._check(process)
            errors.seek(0)
            error = errors.read()
        result = subprocess.CompletedProcess(
            command,
            process.returncode,
            output.decode(errors="replace") if text else output,
            error.decode(errors="replace") if text else error,
        )
        if check and result.returncode:
            raise subprocess.CalledProcessError(
                result.returncode, command, output=result.stdout, stderr=result.stderr
            )
        return result

    def _check(self, process):
        if self.cancelled.is_set():
            raise ExportCancelled("Export cancelled")

    @staticmethod
    def _progress(lines, callback):
        while True:
            try:
                line = lines.get_nowait().decode(errors="replace").strip()
            except queue.Empty:
                return
            if line.startswith("out_time_us="):
                try:
                    callback(max(0, float(line.split("=", 1)[1]) / 1_000_000))
                except ValueError:
                    continue


def _windows_job(process):
    """Keep child processes owned by one handle; supported on Windows 8+."""
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_int64),
            ("job_time", ctypes.c_int64),
            ("flags", wintypes.DWORD),
            ("minimum_working_set", ctypes.c_size_t),
            ("maximum_working_set", ctypes.c_size_t),
            ("active_processes", wintypes.DWORD),
            ("affinity", ctypes.c_size_t),
            ("priority", wintypes.DWORD),
            ("scheduling", wintypes.DWORD),
        ]

    class Extended(ctypes.Structure):
        _fields_ = [
            ("basic", Basic),
            ("io_counters", ctypes.c_uint64 * 6),
            ("process_memory", ctypes.c_size_t),
            ("job_memory", ctypes.c_size_t),
            ("peak_process_memory", ctypes.c_size_t),
            ("peak_job_memory", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel.SetInformationJobObject.restype = wintypes.BOOL
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    handle = kernel.CreateJobObjectW(None, None)
    if not handle:
        return None
    limits = Extended()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel.SetInformationJobObject(
        handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)
    ) or not kernel.AssignProcessToJobObject(handle, int(process._handle)):
        kernel.CloseHandle(handle)
        return None

    class Job:
        def close(self):
            nonlocal handle
            if handle:
                kernel.CloseHandle(handle)
                handle = None

    return Job()
