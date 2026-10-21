"""Small, explicit OpenRouter speech-to-text requests; no local model."""

import base64
import json
import math
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

MODEL = "openai/whisper-large-v3-turbo"
API = "https://openrouter.ai/api/v1"
MAX_RESPONSE = 8 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def number(value):
    if isinstance(value, bool):
        return None
    try:
        result = float(value)
        return result if math.isfinite(result) and result >= 0 else None
    except (TypeError, ValueError):
        return None


class OpenRouter:
    def __init__(self, opener=None):
        self.open = opener or build_opener(NoRedirect()).open

    def _request(self, path, payload=None, key=None):
        headers = {"Accept": "application/json"}
        if key:
            headers["Authorization"] = "Bearer " + key
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = Request(
            API + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers=headers,
        )
        with self.open(request, timeout=75 if payload else 10) as response:
            data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError("OpenRouter returned an unexpectedly large response")
        try:
            result = json.loads(data)
        except (UnicodeError, json.JSONDecodeError):
            raise ValueError("OpenRouter returned invalid JSON") from None
        if not isinstance(result, dict):
            raise ValueError("OpenRouter returned an invalid response")
        return result

    def quote(self, duration):
        try:
            data = self._request("/models/" + MODEL + "/endpoints")["data"]
            if "transcription" not in data["architecture"]["output_modalities"]:
                raise ValueError("This is not a transcription model")
            rates = [
                price
                for endpoint in data["endpoints"]
                if (price := number(endpoint.get("pricing", {}).get("prompt")))
                is not None
            ]
            if not rates:
                raise ValueError("No current transcription rates were returned")
            return {
                "available": True,
                "model": MODEL,
                "seconds": duration,
                "minimum_usd": min(rates) * duration,
                "maximum_usd": max(rates) * duration,
                "note": "Provider range, not a price ceiling; rates can change.",
            }
        except (KeyError, TypeError, ValueError, OSError, URLError):
            return {
                "available": False,
                "model": MODEL,
                "seconds": duration,
                "note": "Pricing unavailable. Check OpenRouter before starting.",
            }

    def transcribe(self, audio: bytes, key):
        if not 0 < len(audio) < 8 * 1024 * 1024:
            raise ValueError("Expected a small lossless audio chunk")
        payload = {
            "model": MODEL,
            "input_audio": {
                "data": base64.b64encode(audio).decode("ascii"),
                "format": "flac",
            },
            "language": "en",
            "temperature": 0,
            "response_format": "verbose_json",
            "timestamp_granularities": ["segment", "word"],
        }
        # Never include the narration or a prompt: recognition must be independent.
        try:
            try:
                result = self._request("/audio/transcriptions", payload, key)
            except HTTPError as failure:
                detail = failure.read(8192).decode(errors="replace").lower()
                unsupported = (
                    failure.code == 400
                    and any(
                        item in detail
                        for item in (
                            "response_format",
                            "verbose_json",
                            "timestamp_granularities",
                        )
                    )
                    and any(
                        item in detail
                        for item in (
                            "unsupported",
                            "not supported",
                            "not support",
                            "only supports",
                        )
                    )
                )
                if not unsupported:
                    raise
                payload["response_format"] = "json"
                payload.pop("timestamp_granularities")
                result = self._request("/audio/transcriptions", payload, key)
        except HTTPError as failure:
            messages = {
                401: "API key rejected; replace it in the local key field.",
                402: "OpenRouter credit is insufficient.",
                413: "OpenRouter rejected this audio chunk as too large.",
                429: "Rate limit reached; retry later to resume cached chunks.",
            }
            message = messages.get(
                failure.code,
                "OpenRouter request failed; completed chunks are cached. "
                "Check your account before retrying.",
            )
            raise ValueError(message) from None
        except (TimeoutError, OSError, URLError):
            # An ambiguous failure may already be billed; do not retry automatically.
            raise ValueError(
                "OpenRouter connection failed or timed out. "
                "The submitted chunk may have been billed; "
                "check your account before retrying. Completed chunks are cached."
            ) from None
        if not isinstance(result.get("text"), str):
            raise ValueError("OpenRouter returned no transcription text")
        if len(result["text"]) > 1_000_000:
            raise ValueError("OpenRouter transcription text was unexpectedly large")
        return result


def normalize(result, start, end):
    duration = end - start
    output = {
        "start": start,
        "end": end,
        "text": result["text"].strip(),
        "words": [],
        "segments": [],
        "cost_usd": None,
    }
    usage = result.get("usage")
    if isinstance(usage, dict):
        output["cost_usd"] = number(usage.get("cost"))
    for field in ("words", "segments"):
        items = result.get(field)
        if not isinstance(items, list):
            continue
        for item in items[:10000]:
            if not isinstance(item, dict):
                continue
            left, right = number(item.get("start")), number(item.get("end"))
            text = item.get("word" if field == "words" else "text")
            if (
                left is None
                or right is None
                or not isinstance(text, str)
                or not text.strip()
                or not left < right
                or left >= duration
                or right > duration + 1
            ):
                continue
            output[field].append(
                {
                    "start": round(start + left, 4),
                    "end": round(start + min(duration, right), 4),
                    "text": text.strip(),
                }
            )
        output[field].sort(key=lambda item: (item["start"], item["end"]))
    output["timing_source"] = (
        "provider words"
        if output["words"]
        else "provider segments"
        if output["segments"]
        else "estimated within audio chunk"
    )
    return output
