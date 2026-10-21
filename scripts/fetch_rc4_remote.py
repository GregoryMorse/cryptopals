"""Fetch, verify, and cache a completed remote Challenge 56 sample.

Run once after ``rc4_remote_worker.py status`` reports the full sample count.
The remote source contains challenge data only; no credentials are copied.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.cache_rc4_empirical import (  # noqa: E402
    CHECKPOINT_NAME,
    RESULT_NAME,
    install,
    verify,
)


def fetch(host: str, remote_dir: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", host):
        raise ValueError("Host must be a DNS name or IPv4 address")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", remote_dir):
        raise ValueError("Remote directory contains unsupported characters")
    output = ROOT / "outputs" / "7.56"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rc4-receipt-", dir=output) as folder:
        staging = Path(folder)
        for name in (RESULT_NAME, CHECKPOINT_NAME):
            subprocess.run(
                [
                    "scp",
                    "-o",
                    "BatchMode=yes",
                    f"{host}:{remote_dir.rstrip('/')}/{name}",
                    str(staging / name),
                ],
                check=True,
            )
        verify(staging / RESULT_NAME)
        return install(staging)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="157.181.172.111")
    parser.add_argument("--remote-dir", default="rc4-calibration/outputs/7.56")
    args = parser.parse_args()
    print(json.dumps(fetch(args.host, args.remote_dir), sort_keys=True))


if __name__ == "__main__":
    main()
