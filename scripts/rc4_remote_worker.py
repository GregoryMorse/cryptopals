"""Start, inspect, or stop the checkpointed Challenge 56 collector on Linux.

Run this from a source checkout with a built Release assembly and .NET 10 SDK
installed under ``dotnet/``. The collector's checkpoint is authoritative;
stopping it can discard at most the current one-million-query batch.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
from pathlib import Path

SAMPLES = 1 << 39
PROTOCOL = "2026-10-17-fixed-2p39-v1"
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "outputs" / "7.56"
CHECKPOINT = OUTPUT / f"total-calibration-{SAMPLES}.json"
PID_FILE = OUTPUT / "remote-collector.pid"
LOG = OUTPUT / "remote-collector.log"
DOTNET = ROOT / "dotnet" / "dotnet"
ASSEMBLY = ROOT / "CSharp" / "bin" / "Release" / "net10.0" / "Cryptopals.Education.dll"


def checkpoint() -> dict:
    state = json.loads(CHECKPOINT.read_bytes())
    completed = state["Completed"]
    if (
        state["Version"] != 1
        or state["Samples"] != SAMPLES
        or state["EmpiricalInteriorProtocol"] != PROTOCOL
        or not isinstance(completed, int)
        or not 0 <= completed <= SAMPLES
        or any(
            len(state[name]) != 256
            or any(not isinstance(x, int) or x < 0 for x in state[name])
            or sum(state[name]) != completed
            for name in ("Z16", "Z32")
        )
    ):
        raise ValueError("Invalid RC4 remote checkpoint")
    return state


def active_pid() -> int | None:
    if not PID_FILE.exists():
        return None
    pid = int(PID_FILE.read_text().strip())
    cmdline = Path(f"/proc/{pid}/cmdline")
    if not cmdline.exists() or b"--calibrate-rc4-56" not in cmdline.read_bytes():
        return None
    return pid


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start", "status", "stop"))
    parser.add_argument("--workers", type=int, default=32)
    args = parser.parse_args()
    state = checkpoint()
    pid = active_pid()
    if args.command == "start":
        if pid is not None:
            raise RuntimeError(f"RC4 collector is already running as PID {pid}")
        if state["Completed"] == SAMPLES:
            raise RuntimeError("RC4 checkpoint is already complete")
        if (
            not 1 <= args.workers <= 128
            or not DOTNET.is_file()
            or not ASSEMBLY.is_file()
        ):
            raise ValueError("Invalid worker count or missing .NET collector")
        with LOG.open("ab") as log:
            process = subprocess.Popen(
                [
                    str(DOTNET),
                    str(ASSEMBLY),
                    "--calibrate-rc4-56",
                    str(SAMPLES),
                    "--workers",
                    str(args.workers),
                ],
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        PID_FILE.write_text(f"{process.pid}\n")
        pid = process.pid
    elif args.command == "stop" and pid is not None:
        os.kill(pid, signal.SIGTERM)
    print(
        json.dumps(
            {
                "command": args.command,
                "pid": pid,
                "completed": state["Completed"],
                "samples": SAMPLES,
                "log": str(LOG),
            }
        )
    )


if __name__ == "__main__":
    main()
