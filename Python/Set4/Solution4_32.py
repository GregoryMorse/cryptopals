"""Recover the 5 ms comparison leak with randomized paired repeated samples."""

import sys

from Python.entropy import FixtureEntropy
from Python.Set4.Solution4_31 import KEY
from Python.Set4.timing import (
    FixtureNoise,
    HmacTimingService,
    VirtualTimingTransport,
    recover_signature,
    recover_signature_noisy_manual,
)
from Python.Set4.timing_http import run_cli
from Python.Set5.sha256_manual import digest as sha256_digest_manual


def solve() -> bytes:
    service = HmacTimingService(key=KEY, delay_us=5000)
    transport = VirtualTimingTransport(service, noise=FixtureNoise(b"Timing noise"))
    return recover_signature(transport, samples=65, paired=True, attempts=2)


def solve_manual() -> bytes:
    service = HmacTimingService(key=KEY, delay_us=5000)
    transport = VirtualTimingTransport(
        service,
        noise=FixtureNoise(
            b"Timing noise",
            entropy=FixtureEntropy(b"Timing noise", digest=sha256_digest_manual),
        ),
        manual=True,
    )
    return recover_signature_noisy_manual(
        transport,
        entropy=FixtureEntropy(b"Timing attacker", digest=sha256_digest_manual),
    )


def challenge32() -> bool:
    reference = solve()
    manual = solve_manual()
    return reference == manual and HmacTimingService(key=KEY).secure_verify_manual(
        "foo", manual
    )


def main(argv: list[str] | None = None) -> None:
    if argv:
        run_cli(argv, delay_ms=5, samples=65)
    else:
        print(f"Recovered HMAC (5 ms noisy model): {solve().hex()}")


if __name__ == "__main__":
    main(sys.argv[1:])
