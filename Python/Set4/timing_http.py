"""Explicit localhost-only HTTP demonstration; no server starts during checks."""

import argparse
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import urlopen

from Python.Set4.timing import (
    HmacTimingService,
    TimingMeasurement,
    recover_signature,
    sleep_us,
)


def make_server(port: int, service: HmacTimingService) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/test":
                self.send_error(404)
                return
            values = parse_qs(parsed.query, keep_blank_values=True)
            try:
                if set(values) != {"file", "signature"} or any(
                    len(v) != 1 for v in values.values()
                ):
                    raise ValueError("Supply one file and one signature")
                signature = bytes.fromhex(values["signature"][0])
                if len(signature) != 20 or len(values["signature"][0]) != 40:
                    raise ValueError("Signature must be 40 hexadecimal characters")
            except ValueError:
                self.send_error(400)
                return
            accepted = service.verify(values["file"][0], signature, sleep_us)
            body = b"OK\n" if accepted else b"Invalid signature\n"
            self.send_response(200 if accepted else 500)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


class HttpTimingTransport:
    def __init__(self, origin: str, file: str = "foo", *, timeout: float = 30):
        parsed = urlparse(origin)
        if parsed.scheme != "http" or parsed.hostname not in (
            "127.0.0.1",
            "localhost",
            "::1",
        ):
            raise ValueError("The educational transport is limited to localhost HTTP")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Use a plain localhost origin")
        self._origin, self._file, self._timeout = origin.rstrip("/"), file, timeout
        self.queries = 0

    def __call__(self, signature: bytes) -> TimingMeasurement:
        url = (
            self._origin
            + "/test?"
            + urlencode({"file": self._file, "signature": signature.hex()})
        )
        start = time.perf_counter_ns()
        try:
            with urlopen(url, timeout=self._timeout) as response:
                response.read()
                accepted = response.status == 200
        except HTTPError as error:
            error.read()
            if error.code != 500:
                raise
            accepted = False
        self.queries += 1
        return TimingMeasurement(accepted, (time.perf_counter_ns() - start) // 1000)


def run_cli(argv: list[str], *, delay_ms: int, samples: int) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server_parser = commands.add_parser("serve")
    server_parser.add_argument("--port", type=int, default=9000)
    server_parser.add_argument("--delay-ms", type=int, default=delay_ms)
    attack_parser = commands.add_parser("attack")
    attack_parser.add_argument("origin")
    attack_parser.add_argument("--file", default="foo")
    attack_parser.add_argument("--samples", type=int, default=samples)
    args = parser.parse_args(argv)
    if args.command == "serve":
        with make_server(
            args.port, HmacTimingService(delay_us=args.delay_ms * 1000)
        ) as server:
            print(f"Timing lab: http://127.0.0.1:{server.server_port}/test", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    else:
        transport = HttpTimingTransport(args.origin, args.file)
        signature = recover_signature(
            transport, samples=args.samples, paired=args.samples > 1, attempts=2
        )
        print(f"Recovered HMAC: {signature.hex()}")
        print(f"HTTP queries: {transport.queries}")
