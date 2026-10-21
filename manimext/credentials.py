"""Backend-only provider credentials; optional Windows account encryption."""

import ctypes
import os
import threading
from pathlib import Path

KEY_ENV = "OPENROUTER_API_KEY"


def dotenv_value(workspace, name):
    """Read a literal value without executing or interpolating dotenv content."""
    path = workspace / ".env"
    if not path.is_file():
        return None
    value = None
    try:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if line.startswith("export "):
                line = line[7:].lstrip()
            key, separator, candidate = line.partition("=")
            if separator and key.strip() == name:
                candidate = candidate.strip()
                if candidate.startswith(("'", '"')):
                    quote = candidate[0]
                    closing = candidate.find(quote, 1)
                    if closing < 0 or (
                        candidate[closing + 1 :].strip()
                        and not candidate[closing + 1 :].strip().startswith("#")
                    ):
                        raise ValueError(
                            "Use an unquoted key or one quoted literal in .env"
                        )
                    candidate = candidate[1:closing]
                else:
                    candidate = candidate.split(" #", 1)[0].rstrip()
                value = candidate or None
    except (OSError, UnicodeError):
        raise ValueError("The workspace .env file could not be read") from None
    return value


def validate_key(value):
    if (
        not isinstance(value, str)
        or not value.startswith("sk-or-")
        or not 20 <= len(value) <= 512
        or any(ord(char) < 33 or ord(char) > 126 for char in value)
    ):
        raise ValueError("Enter a valid OpenRouter API key in the local password field")
    return value


def _protect(data, *, decrypt=False):
    if os.name != "nt":
        raise ValueError("Encrypted key storage is available on Windows only")

    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_ulong), ("data", ctypes.POINTER(ctypes.c_byte))]

    buffer = ctypes.create_string_buffer(data)
    incoming = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
    outgoing = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    function.argtypes = [
        ctypes.POINTER(Blob),
        ctypes.c_void_p if decrypt else ctypes.c_wchar_p,
        ctypes.POINTER(Blob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(Blob),
    ]
    function.restype = ctypes.c_int
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if not function(
        ctypes.byref(incoming),
        None if decrypt else "Manim extension: OpenRouter",
        None,
        None,
        None,
        1,
        ctypes.byref(outgoing),
    ):
        raise ValueError("Windows could not unlock or save the encrypted API key")
    try:
        return ctypes.string_at(outgoing.data, outgoing.size)
    finally:
        kernel.LocalFree(outgoing.data)


class CredentialStore:
    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.path = workspace / ".manimext-secrets" / "openrouter.dpapi"
        self.lock = threading.RLock()
        self.session_key = None
        self.ignore_environment = False

    def key(self):
        with self.lock:
            if self.session_key:
                return self.session_key
            if not self.ignore_environment and os.environ.get(KEY_ENV):
                return validate_key(os.environ[KEY_ENV])
            if not self.ignore_environment and (
                value := dotenv_value(self.workspace, KEY_ENV)
            ):
                return validate_key(value)
            if self.path.is_file() and os.name == "nt":
                try:
                    return validate_key(
                        _protect(self.path.read_bytes(), decrypt=True).decode("ascii")
                    )
                except (OSError, UnicodeError, ValueError):
                    raise ValueError(
                        "Saved API key cannot be unlocked; enter a replacement locally"
                    ) from None
            raise ValueError(
                "Add your replacement OpenRouter API key on the publishing page"
            )

    def status(self):
        with self.lock:
            try:
                self.key()
                configured = True
                error = None
            except ValueError as failure:
                configured = False
                error = (
                    str(failure)
                    if self.path.is_file() or (self.workspace / ".env").is_file()
                    else None
                )
            storage = (
                "session"
                if self.session_key
                else "environment"
                if not self.ignore_environment and os.environ.get(KEY_ENV)
                else ".env"
                if configured
                and not self.ignore_environment
                and dotenv_value(self.workspace, KEY_ENV)
                else "Windows account encryption"
                if configured and self.path.is_file()
                else "none"
            )
            return {
                "configured": configured,
                "storage": storage,
                "can_remember": os.name == "nt",
                "error": error,
            }

    def configure(self, value, remember=False):
        value = validate_key(value.strip() if isinstance(value, str) else value)
        if not isinstance(remember, bool):
            raise ValueError("Invalid key storage choice")
        with self.lock:
            if remember:
                encrypted = _protect(value.encode("ascii"))
                self.path.parent.mkdir(parents=True, exist_ok=True)
                pending = self.path.with_suffix(".pending")
                try:
                    pending.write_bytes(encrypted)
                    pending.replace(self.path)
                finally:
                    pending.unlink(missing_ok=True)
                self.session_key = None
                self.ignore_environment = True
            else:
                self.path.unlink(missing_ok=True)
                self.session_key = value
            return self.status()

    def forget(self):
        with self.lock:
            self.session_key = None
            self.ignore_environment = True
            self.path.unlink(missing_ok=True)
            return self.status()
