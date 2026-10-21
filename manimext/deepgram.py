"""Backend-only Deepgram session grants; browser receives a short-lived token."""

import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener

from manimext.credentials import dotenv_value
from manimext.openrouter import NoRedirect


class Deepgram:
    def __init__(self, workspace, opener=None):
        self.workspace = workspace
        self.open = opener or build_opener(NoRedirect()).open

    def key(self):
        key = os.environ.get("DEEPGRAM_API_KEY") or dotenv_value(
            self.workspace, "DEEPGRAM_API_KEY"
        )
        if not key or not isinstance(key, str) or any(char.isspace() for char in key):
            raise ValueError("Put a Deepgram Project API key in the workspace .env")
        return key

    def configured(self):
        try:
            self.key()
            return True
        except ValueError:
            return False

    def grant(self):
        request = Request(
            "https://api.deepgram.com/v1/auth/grant",
            data=b'{"ttl_seconds":30}',
            headers={
                "Authorization": "Token " + self.key(),
                "Content-Type": "application/json",
            },
        )
        try:
            with self.open(request, timeout=15) as response:
                data = json.loads(response.read(65536))
        except HTTPError as error:
            if error.code == 403:
                raise ValueError(
                    "Deepgram requires a Project API key with Member permissions. "
                    "Replace DEEPGRAM_API_KEY in .env; browser speech still works."
                ) from None
            raise ValueError("Deepgram could not create a streaming session") from None
        except (OSError, URLError, json.JSONDecodeError):
            raise ValueError("Deepgram session connection failed") from None
        if not isinstance(data.get("access_token"), str):
            raise ValueError("Deepgram returned an invalid session token")
        return {
            "access_token": data["access_token"],
            "expires_in": data.get("expires_in", 30),
        }
