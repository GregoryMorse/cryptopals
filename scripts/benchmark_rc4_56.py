"""Measure a real Challenge 56 oracle call, including fresh secure key generation."""

import argparse
import json
import sys
from time import perf_counter

from _common import ROOT

sys.path.insert(0, str(ROOT))

from Python.Set7.Solution7_56 import (
    REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
    Z16_INDEX,
    Rc4CookieOracle,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=int)
    args = parser.parse_args()
    if not 1 <= args.samples <= 10_000_000:
        parser.error("samples must be between 1 and 10,000,000")

    oracle = Rc4CookieOracle()
    prefix = b"A" * Z16_INDEX
    for _ in range(min(args.samples, 1_000)):
        oracle.encrypt(prefix)
    before = oracle.queries
    start = perf_counter()
    for _ in range(args.samples):
        oracle.encrypt(prefix)
    elapsed = perf_counter() - start
    assert oracle.queries - before == args.samples
    rate = args.samples / elapsed
    total = 16 * REFERENCE_CONDITIONAL_SAMPLE_BUDGET
    print(
        json.dumps(
            {
                "samples": args.samples,
                "elapsedSeconds": elapsed,
                "queriesPerSecond": rate,
                "conditionalReferenceQueries": total,
                "projectedDays": total / rate / 86_400,
                "includesSecureEntropy": True,
            }
        )
    )


if __name__ == "__main__":
    main()
