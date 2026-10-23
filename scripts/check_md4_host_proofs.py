"""Compile and audit the Challenge 55 host-refinement endpoints in order.

This is a focused source/axiom check, not the complete repository gate.
Use --resume only to reuse unchanged successful entries in its receipt.
"""

import argparse
import json
import re
import subprocess
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic

from _common import ROOT, entrypoint, tool_environment
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, lean_path


MODULES = (
    "MD4HostC5Replay55", "MD4HostD5Replay55", "MD4HostB5Replay55",
    "MD4HostSelector55", "MD4HostEarlyProgram55", "MD4HostProgram55", "MD4HostComplete55",
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    output = ROOT / "outputs/benchmarks/md4-host-refinement-audit.json"
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": False,
        "scope": "Focused Challenge 55 algorithmic source and standard-only axiom audit",
        "toolchain": (ROOT / "lean/lean-toolchain").read_text().strip(),
        "theorems": 0, "modules": [], "sourceSha256": {},
    }
    if args.resume and output.exists():
        report = json.loads(output.read_text(encoding="utf-8"))
        completed = [item["module"] for item in report["modules"]]
        assert list(MODULES[:len(completed)]) == completed
        for name, expected in report["sourceSha256"].items():
            assert sha256((ROOT / name).read_bytes()).hexdigest() == expected, name
        report["passed"] = False
    completed = {item["module"] for item in report["modules"]}
    environment = tool_environment()
    environment["LEAN_PATH"] = lean_path()
    for module in MODULES:
        if module in completed:
            print(f"REUSE unchanged verified {module}", flush=True)
            continue
        cap = 2048
        timings = []
        source_hashes = {}
        for name in (module, "Audit" + module):
            path = ROOT / "lean" / f"{name}.lean"
            source_hashes[path.relative_to(ROOT).as_posix()] = sha256(path.read_bytes()).hexdigest()
            print(f"BUILD {name} -M{cap}", flush=True)
            started = monotonic()
            result = subprocess.run(
                ["lean", f"-M{cap}", "-o", f".lake/build/lib/lean/{name}.olean", f"{name}.lean"],
                cwd=ROOT / "lean", env=environment, capture_output=True, text=True, encoding="utf-8",
            )
            timings.append(round(monotonic() - started, 3))
            if result.returncode:
                print(result.stdout + result.stderr, flush=True)
                raise RuntimeError(f"{name} failed with exit {result.returncode}")
        expected = re.findall(r"^#print axioms (\S+)$", path.read_text(encoding="utf-8"), re.M)
        declarations = re.findall(
            r"^theorem (\w+)", (ROOT / "lean" / f"{module}.lean").read_text(encoding="utf-8"), re.M
        )
        assert expected == [f"Cryptopals.{module}.{name}" for name in declarations], module
        found = DEPENDENCIES.findall(result.stdout)
        assert [name for name, _ in found] == expected, result.stdout
        used = set()
        for _, dependencies in found:
            used.update(part.strip() for part in dependencies.split(",") if part.strip())
        assert used <= ALLOWED_AXIOMS, used - ALLOWED_AXIOMS
        for name, expected_hash in source_hashes.items():
            assert sha256((ROOT / name).read_bytes()).hexdigest() == expected_hash, name
        report["sourceSha256"].update(source_hashes)
        report["modules"].append({
            "module": module, "theorems": len(expected), "memoryCapMiB": cap,
            "sourceSeconds": timings[0], "auditSeconds": timings[1], "axioms": sorted(used),
        })
        report["theorems"] += len(expected)
        output.parent.mkdir(exist_ok=True, parents=True)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"PASS {module}: {len(expected)} endpoints", flush=True)
    report["passed"] = True
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (ROOT / "docs/benchmarks/md4-host-refinement-audit.json").write_text(
        output.read_text(encoding="utf-8"), encoding="utf-8"
    )
    print(f"PASS: {report['theorems']} endpoints; standard foundational axioms only", flush=True)


if __name__ == "__main__":
    entrypoint(main)
