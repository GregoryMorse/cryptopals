"""Verify the pinned PARIS256 call-870 propagation receipt.

The default check validates the public receipt's arithmetic. ``--replay``
builds the pinned Go 1.8.1/1.8.2 releases and uses GDB to compare every
subtraction input/output in both CVE-2017-8932 vectors. ``--download``
fetches the SHA-256-pinned archives first if needed (Windows amd64 only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from _common import ROOT
from check_paris256_history import GO_SOURCE, RESEARCH, release_tool

sys.path.insert(0, str(ROOT))
from Python.Set8.p256_carry_fault import (  # noqa: E402
    CARRY_GAP,
    PRIME,
    assembly_inline_double,
    assembly_limb_trace_raw,
    assembly_trace_raw,
    patched_subtract_raw,
)

RECEIPT = ROOT / "data/paris256-go-regression.json"
GDB_SCRIPT = ROOT / "scripts/paris256_trace_gdb.py"
LEAN_CERTIFICATE = ROOT / "lean/P256HistoricalCall870.lean"

LEAN_RECEIPT_FIELDS = {
    "left": "trigger_left_hex",
    "right": "trigger_right_hex",
    "vulnerableY": "vulnerable_y_hex",
    "patchedY": "patched_y_hex",
    "vulnerableInline": "vulnerable_inline_hex",
    "patchedInline": "patched_inline_hex",
}


@dataclass(frozen=True)
class Call:
    left: int
    right: int
    caller: int
    parent_y: int | None


@dataclass(frozen=True)
class Trace:
    calls: dict[int, Call]
    returns: dict[int, int]
    inline: dict[int, int]


def read_trace(path: Path) -> Trace:
    calls: dict[int, Call] = {}
    returns: dict[int, int] = {}
    inline: dict[int, int] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        fields = line.split("\t")
        kind, index = fields[0], int(fields[1])
        if kind == "S":
            _, _, left, right, caller, parent_y = fields
            calls[index] = Call(
                int(left, 16),
                int(right, 16),
                int(caller, 16),
                int(parent_y, 16) if parent_y else None,
            )
        elif kind == "R":
            returns[index] = int(fields[2], 16)
        elif kind == "D":
            inline[index] = int(fields[2], 16)
        else:
            raise ValueError(f"Unexpected GDB trace row: {line}")
    if sorted(calls) != list(range(1, 2801)) or calls.keys() != returns.keys():
        raise ValueError("Historical trace must contain 2,800 complete calls")
    if inline.keys() != {871}:
        raise ValueError("Historical trace lacks the targeted inline output")
    return Trace(calls, returns, inline)


def verify_receipt(receipt: dict[str, object]) -> None:
    left = int(str(receipt["trigger_left_hex"]), 16)
    right = int(str(receipt["trigger_right_hex"]), 16)
    difference = left - right
    if not 0 <= right <= left < PRIME or not CARRY_GAP <= 2 * difference:
        raise ValueError("Pinned subtraction is outside the upper fault interval")
    if not difference < CARRY_GAP:
        raise ValueError("Pinned subtraction does not trigger the carry fault")
    vulnerable = assembly_trace_raw(left, right).output
    patched = patched_subtract_raw(left, right)
    if vulnerable != int(str(receipt["vulnerable_y_hex"]), 16):
        raise ValueError("Pinned vulnerable subtraction result changed")
    if patched != int(str(receipt["patched_y_hex"]), 16):
        raise ValueError("Pinned patched subtraction result changed")
    if vulnerable != int(str(receipt["next_double_y_vulnerable_hex"]), 16):
        raise ValueError("Vulnerable output was not carried to the next double")
    if patched != int(str(receipt["next_double_y_patched_hex"]), 16):
        raise ValueError("Patched output was not carried to the next double")
    if assembly_inline_double(vulnerable).output != int(
        str(receipt["vulnerable_inline_hex"]), 16
    ):
        raise ValueError("Vulnerable inline-double output changed")
    if assembly_inline_double(patched).output != int(
        str(receipt["patched_inline_hex"]), 16
    ):
        raise ValueError("Patched inline-double output changed")
    if (2 * difference - CARRY_GAP) % PRIME == (2 * difference) % PRIME:
        raise ValueError("Pinned inline outputs have the same field residue")
    print("Pinned call-870 subtraction and inline-doubling arithmetic passed")


def verify_lean_certificate_literals(receipt: dict[str, object]) -> None:
    """Reject a receipt whose constants differ from the checked Lean theorem."""
    source = LEAN_CERTIFICATE.read_text(encoding="utf-8")
    definitions = dict(
        re.findall(
            r"^def (\w+) : Nat :=\s*\n\s*(0x[0-9a-fA-F]+)",
            source,
            re.MULTILINE,
        )
    )
    for name, field in LEAN_RECEIPT_FIELDS.items():
        if name not in definitions or int(definitions[name], 16) != int(
            str(receipt[field]), 16
        ):
            raise ValueError(f"Lean constant {name} differs from the trace receipt")
    print("Lean certificate literals match the pinned trace receipt")


def choose_gdb(requested: str | None) -> str:
    if requested:
        return requested
    found = shutil.which("gdb")
    if found:
        return found
    fallback = Path(r"C:\Program Files\Inkscape\bin\gdb.exe")
    if fallback.exists():
        return str(fallback)
    raise FileNotFoundError("GDB not found; pass --gdb with its executable path")


def replay(version: str, *, download: bool, gdb: str) -> tuple[Trace, Path]:
    go = release_tool(version, download)
    environment = os.environ.copy()
    environment["GOROOT"] = str(go.parent.parent)
    environment["GOPATH"] = str(RESEARCH)
    executable = RESEARCH / f"historical_vectors_{version.replace('.', '')}.exe"
    subprocess.run(
        [str(go), "build", "-gcflags=-N -l", "-o", str(executable), str(GO_SOURCE)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    trace_path = RESEARCH / f"trace_{version.replace('.', '')}_replay.tsv"
    environment["PARIS_TRACE_FILE"] = str(trace_path)
    relative_executable = executable.relative_to(ROOT).as_posix()
    result = subprocess.run(
        [
            gdb,
            "-batch",
            "-ex",
            f"file {relative_executable}",
            "-ex",
            "source scripts/paris256_trace_gdb.py",
            "-ex",
            "run",
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    if "Python Exception" in result.stderr or "exited normally" not in result.stdout:
        raise RuntimeError(
            f"GDB did not complete the Go {version} trace:\n{result.stderr}"
        )
    return read_trace(trace_path), trace_path


def verify_replay(
    receipt: dict[str, object],
    vulnerable: Trace,
    patched: Trace,
    paths: tuple[Path, Path],
) -> None:
    for version, trace, path in (
        ("181", vulnerable, paths[0]),
        ("182", patched, paths[1]),
    ):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != receipt["trace_sha256"][version]:
            raise ValueError(f"Go {version} complete trace digest changed")
        for index, call in trace.calls.items():
            expected = (
                assembly_trace_raw(call.left, call.right).output
                if version == "181"
                else patched_subtract_raw(call.left, call.right)
            )
            if version == "181":
                limb = assembly_limb_trace_raw(call.left, call.right).output
                if limb != expected:
                    raise ValueError(
                        f"Python raw limb/aggregate mismatch at call {index}"
                    )
            if trace.returns[index] != expected:
                raise ValueError(
                    f"Go {version} assembly-model mismatch at call {index}"
                )
        print(f"Go {version}: all 2,800 subtraction returns match the source model")

    trigger = int(receipt["trigger_call"])
    first = int(receipt["first_field_divergence_call"])
    for index in range(1, first):
        old, new = vulnerable.calls[index], patched.calls[index]
        if old.caller != new.caller or (
            old.left % PRIME,
            old.right % PRIME,
            vulnerable.returns[index] % PRIME,
        ) != (new.left % PRIME, new.right % PRIME, patched.returns[index] % PRIME):
            raise ValueError(f"Field behavior diverged before call {first}: {index}")
    old, new = vulnerable.calls[first], patched.calls[first]
    if (old.left % PRIME, old.right % PRIME) == (new.left % PRIME, new.right % PRIME):
        raise ValueError("The published first field divergence did not occur")
    if (vulnerable.calls[trigger].left, vulnerable.calls[trigger].right) != (
        int(str(receipt["trigger_left_hex"]), 16),
        int(str(receipt["trigger_right_hex"]), 16),
    ) or vulnerable.calls[trigger] != patched.calls[trigger]:
        raise ValueError("Call-870 trigger operands changed")
    for trace, y_key, inline_key in (
        (vulnerable, "vulnerable_y_hex", "vulnerable_inline_hex"),
        (patched, "patched_y_hex", "patched_inline_hex"),
    ):
        y = int(str(receipt[y_key]), 16)
        if trace.returns[trigger] != y or trace.calls[871].parent_y != y:
            raise ValueError("Call-870 result did not enter the next point double")
        if trace.inline[871] != int(str(receipt[inline_key]), 16):
            raise ValueError("Historical inline-doubling register changed")
    print("First field divergence is call 872 after the proved y-coordinate carry loss")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--gdb")
    options = parser.parse_args()
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    verify_receipt(receipt)
    verify_lean_certificate_literals(receipt)
    if options.replay:
        if sys.platform != "win32":
            raise SystemExit("This replay uses the pinned Windows amd64 Go releases")
        gdb = choose_gdb(options.gdb)
        old, old_path = replay("1.8.1", download=options.download, gdb=gdb)
        new, new_path = replay("1.8.2", download=options.download, gdb=gdb)
        verify_replay(receipt, old, new, (old_path, new_path))


if __name__ == "__main__":
    main()
