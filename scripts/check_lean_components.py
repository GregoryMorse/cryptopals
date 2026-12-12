"""Replay scoped Lean proof receipts against existing dependency builds.

Each receipt lists its modules in compilation order. Fresh objects live in
one temporary directory ahead of the normal Lean search path. This check
does not replace the clean, combined release build.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

from _common import ROOT
from check_proof_coverage import (
    ALLOWED_AXIOMS,
    DEPENDENCIES,
    IMPORT,
    NAMESPACE,
    PRINT,
    THEOREM,
    lean_path,
    reject_unproved_markers,
    without_comments,
)

LEAN = ROOT / "lean"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect_receipt(path, defaults):
    receipt = json.loads(path.read_text(encoding="utf-8"))
    modules = receipt["freshModules"]
    require(
        modules and len(modules) == len(set(modules)), f"{path}: invalid module list"
    )
    digests, declarations, audits = {}, [], []
    for name in modules:
        require(
            re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name) and name in defaults,
            f"{name}: expected a registered root",
        )
        src = LEAN / f"{name}.lean"
        text = src.read_text(encoding="utf-8")
        digests[src.relative_to(ROOT).as_posix()] = hashlib.sha256(
            text.encode()
        ).hexdigest()
        code = without_comments(text)
        reject_unproved_markers(src, code)
        for dependency in IMPORT.findall(code):
            if dependency in modules:
                require(
                    modules.index(dependency) < modules.index(name),
                    f"{dependency} must be compiled before {name}",
                )
        if names := THEOREM.findall(code):
            namespaces = NAMESPACE.findall(code)
            require(len(namespaces) == 1, f"{name}: expected one namespace")
            declarations.extend(f"{namespaces[0]}.{item}" for item in names)
        audits.extend(PRINT.findall(code))
    require(digests == receipt["sourceSha256LF"], f"{path}: source hash mismatch")
    require(
        audits == receipt["theorems"] and len(audits) == receipt["theoremCount"],
        f"{path}: audit list differs from receipt",
    )
    require(
        audits
        and sorted(declarations) == sorted(audits)
        and len(set(audits)) == len(audits),
        f"{path}: missing, extra or duplicate theorem names",
    )
    return modules, audits


def peak_working_set(process):
    """Read the Windows peak while the completed child's handle is still open."""
    if os.name != "nt" or not hasattr(process, "_handle"):
        return None
    import ctypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("size", ctypes.c_uint32),
            ("page_faults", ctypes.c_uint32),
            ("peak_working_set", ctypes.c_size_t),
            ("working_set", ctypes.c_size_t),
            ("quota_and_pagefile", ctypes.c_size_t * 6),
        ]

    counters = ProcessMemoryCounters()
    counters.size = ctypes.sizeof(counters)
    if ctypes.windll.psapi.GetProcessMemoryInfo(
        ctypes.c_void_p(int(process._handle)), ctypes.byref(counters), counters.size
    ):
        return counters.peak_working_set
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", nargs="+", type=Path)
    parser.add_argument(
        "--lean", default="lean", help="Path to the pinned Lean executable"
    )
    parser.add_argument(
        "--memory-mib", type=int, default=2048, help="Lean -M limit per compiler"
    )
    args = parser.parse_args()
    require(args.memory_mib > 0, "The compiler memory limit must be positive")
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    defaults = set(config["defaultTargets"]) & {
        entry["name"] for entry in config["lean_lib"]
    }
    batches = [inspect_receipt(path, defaults) for path in args.receipts]
    required = (LEAN / "lean-toolchain").read_text().strip().split(":v")[-1]
    version = subprocess.check_output([args.lean, "--version"], cwd=LEAN, text=True)
    require(
        f"version {required}," in version, f"Expected Lean {required}, got {version}"
    )
    print(version.strip(), flush=True)
    with tempfile.TemporaryDirectory(prefix="lean-components-") as work:
        env = dict(
            os.environ, LEAN_NUM_THREADS="1", LEAN_PATH=work + os.pathsep + lean_path()
        )
        checked = {}
        for path, (modules, expected) in zip(args.receipts, batches, strict=True):
            reports = []
            for name in modules:
                if name not in checked:
                    command = [
                        args.lean,
                        "-M",
                        str(args.memory_mib),
                        "-DwarningAsError=true",
                        f"--root={LEAN}",
                        "-o",
                        str(Path(work) / f"{name}.olean"),
                        str(LEAN / f"{name}.lean"),
                    ]
                    start = time.monotonic()
                    with subprocess.Popen(
                        command,
                        cwd=LEAN,
                        env=env,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        encoding="utf-8",
                    ) as run:
                        stdout, stderr = run.communicate()
                        peak = peak_working_set(run)
                    detail = f", peak working set {peak} bytes" if peak else ""
                    print(
                        f"{name}: {time.monotonic() - start:.2f} s{detail}", flush=True
                    )
                    require(
                        run.returncode == 0 and not stderr.strip(),
                        f"{name}: {stdout}{stderr}",
                    )
                    checked[name] = DEPENDENCIES.findall(stdout)
                for theorem, axioms in checked[name]:
                    used = {a.strip() for a in axioms.split(",") if a.strip()}
                    require(
                        used <= ALLOWED_AXIOMS, f"{theorem}: unexpected axioms {used}"
                    )
                    reports.append(theorem)
            require(
                reports == expected, f"{path}: missing or unexpected Lean audit output"
            )
            print(
                f"{path.name}: {len(reports)} names and axiom lists verified",
                flush=True,
            )


if __name__ == "__main__":
    main()
