"""Recover an HMAC through the challenge's 50 ms byte comparison leak."""

import sys

from Python.Set4.timing import (
    HmacTimingService,
    VirtualTimingTransport,
    recover_signature,
    recover_signature_manual,
)
from Python.Set4.timing_http import run_cli

KEY = b"Timing lab secret"


def solve() -> bytes:
    service = HmacTimingService(key=KEY)
    transport = VirtualTimingTransport(service)
    return recover_signature(transport)


def solve_manual() -> bytes:
    service = HmacTimingService(key=KEY)
    transport = VirtualTimingTransport(service, manual=True)
    return recover_signature_manual(transport)


def challenge31() -> bool:
    service = HmacTimingService(key=KEY)
    reference = solve()
    manual = solve_manual()
    return reference == manual and service.secure_verify_manual("foo", manual)


def main(argv: list[str] | None = None) -> None:
    if argv:
        run_cli(argv, delay_ms=50, samples=1)
    else:
        print(f"Recovered HMAC (50 ms model): {solve().hex()}")


if __name__ == "__main__":
    main(sys.argv[1:])
