"""Audit all RC4 empirical-table L2 certificates against current Lake artifacts.

This verifies reference-table arithmetic only. It deliberately does not
assert the missing actual-uniform-key RC4 interior premise.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, entrypoint
from build_lean_serial import invoke, lake_path
from check_proofs import ALLOWED_AXIOMS, DEPENDENCIES
from inspect_rc4_reference import load_derived_counts


AUDITS = (
    "AuditSet7RC4L2Z16",
    "AuditSet7RC4L2Z32",
    "AuditSet7RC4L2Math",
    "AuditSet7RC4L2Numeric",
    "AuditSet7RC4L2Concrete",
    "AuditSet7RC4L2Transfer",
)


def lean_reference_row(source: str, prefix: str) -> tuple[int, ...]:
    """Read all 256 pinned numerals; reject layout changes for manual review."""
    lines = source.splitlines()
    marker = f"def {prefix}CountChunks : Array (Array Nat) := #["
    try:
        start = lines.index(marker) + 1
        end = lines.index("]", start)
    except ValueError as error:
        raise RuntimeError(f"Missing {prefix} Lean reference row") from error
    chunks = []
    for line in lines[start:end]:
        match = re.fullmatch(r"\s*#\[([0-9, ]+)\],?", line)
        if match is None:
            raise RuntimeError(f"Unexpected {prefix} Lean count syntax: {line!r}")
        values = tuple(int(value) for value in match.group(1).split(", "))
        if len(values) != 16:
            raise RuntimeError(f"Expected 16 values in each {prefix} chunk")
        chunks.extend(values)
    if len(chunks) != 256:
        raise RuntimeError(f"Expected 256 values in {prefix} Lean row")
    return tuple(chunks)


def main() -> None:
    lean = ROOT / "lean"
    reference_source = (lean / "RC4ReferenceCounts.lean").read_text(
        encoding="utf-8"
    )
    published_rows = load_derived_counts(ROOT / "data/rc4_reference_z16_z32.tsv")
    if lean_reference_row(reference_source, "z16") != published_rows[15]:
        raise RuntimeError("Lean z16 constants differ from the pinned reference data")
    if lean_reference_row(reference_source, "z32") != published_rows[31]:
        raise RuntimeError("Lean z32 constants differ from the pinned reference data")
    lake = lake_path(None)
    current = invoke(lake, list(AUDITS), check_only=True)
    if current.returncode:
        raise RuntimeError(
            "RC4 L2 Lake artifacts are stale. Run: "
            "python scripts/build_lean_serial.py AuditSet7RC4L2Transfer\n"
            + (current.stdout + current.stderr)[-2000:]
        )
    environment = os.environ.copy()
    environment["LEAN_PATH"] = os.pathsep.join(
        str(path)
        for path in (
            lean / ".lake/build/lib/lean",
            *(lean / ".lake/packages").glob("*/.lake/build/lib/lean"),
        )
    )
    compiler = Path(lake).with_name("lean.exe" if os.name == "nt" else "lean")
    dependencies = {}
    source_hashes = {}
    expected_all = []
    for name in AUDITS:
        source = lean / f"{name}.lean"
        text = source.read_text(encoding="utf-8")
        expected = re.findall(r"^#print axioms (\S+)$", text, re.MULTILINE)
        if not expected:
            raise RuntimeError(f"No audited declarations in {name}")
        setup = lean / ".lake/build/ir" / f"{name}.setup.json"
        result = subprocess.run(
            [str(compiler), "-M", "2048", str(source), "--setup", str(setup)],
            cwd=lean,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode:
            raise RuntimeError(f"{name}: {(result.stdout + result.stderr)[-3000:]}")
        found = DEPENDENCIES.findall(result.stdout)
        if [declaration for declaration, _ in found] != expected:
            raise RuntimeError(f"{name}: missing or unexpected axiom output")
        for declaration, axioms in found:
            used = {value.strip() for value in axioms.split(",") if value.strip()}
            if unexpected := used - ALLOWED_AXIOMS:
                raise RuntimeError(f"{declaration} uses {sorted(unexpected)}")
            dependencies[declaration] = sorted(used)
        expected_all.extend(expected)
        source_hashes[f"lean/{name}.lean"] = sha256(source.read_bytes()).hexdigest()
    if len(expected_all) != 115 or len(set(expected_all)) != 115:
        raise RuntimeError(f"Expected 115 distinct results, found {len(expected_all)}")
    modules = (
        "RC4L2Core",
        *(f"RC4L2Z16Chunk{block:02X}" for block in range(32)),
        "RC4L2Z16",
        *(f"RC4L2Z32Chunk{block:02X}" for block in range(32)),
        "RC4L2Z32",
        "RC4L2Math",
        "RC4L2Bridge",
        "RC4L2Variance",
        "RC4L2VarianceBridge",
        "RC4L2Numeric",
        "RC4L2Concrete",
        "RC4L2Transfer",
    )
    declared = {
        f"Cryptopals.{('RC4L2Math' if module == 'RC4L2Variance' else module)}.{theorem}"
        for module in modules
        for theorem in re.findall(
            r"^theorem (\w+)",
            (lean / f"{module}.lean").read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    }
    if set(expected_all) != declared:
        raise RuntimeError("RC4 L2 public theorem/audit coverage differs")
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "toolchain": (lean / "lean-toolchain").read_text(encoding="utf-8").strip(),
        "passed": True,
        "theorems": len(expected_all),
        "allowedAxioms": sorted(ALLOWED_AXIOMS),
        "axiomDependencies": dependencies,
        "auditSourceSha256": source_hashes,
        "proofSourceSha256": {
            f"lean/{module}.lean": sha256(
                (lean / f"{module}.lean").read_bytes()
            ).hexdigest()
            for module in modules
        },
        "referenceSourceSha256": sha256(
            (lean / "RC4ReferenceCounts.lean").read_bytes()
        ).hexdigest(),
        "referenceDataSha256": sha256(
            (ROOT / "data/rc4_reference_z16_z32.tsv").read_bytes()
        ).hexdigest(),
        "referenceDataParityVerified": True,
        "scope": "Empirical reference-table L2 distances, 510 rounded-score interior margins, and conditional squared-distance transfer; not the actual RC4 population distance.",
        "actualPopulationInteriorProved": False,
        "unconditionalFailureBoundCertified": False,
    }
    output = ROOT / "docs/benchmarks/rc4-l2-proofs.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: {len(expected_all)} RC4 L2 results; report {output}")


if __name__ == "__main__":
    entrypoint(main)
