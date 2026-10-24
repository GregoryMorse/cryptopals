"""Build and audit the completed Challenge 57 source-refinement modules.

The complete manual CRT/release and ideal-tag probability compositions
remain separate obligations until their modules join this explicit list.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, entrypoint
from build_lean_serial import dependency_order, invoke, lake_path
from check_curve_order59_remote import focused_configuration
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES

MODULES = ("SubgroupSource57", "SubgroupPlan57", "SubgroupArithmetic57")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    lean = ROOT / "lean"
    audits = ["Audit" + name for name in MODULES]
    closure, _ = dependency_order(audits)
    files = [f"lean/{name.replace('.', '/')}.lean" for name in closure]
    files += ["lean/lakefile.toml", "lean/lake-manifest.json", "lean/lean-toolchain"]
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in files}
    focused = focused_configuration(
        (lean / "lakefile.toml").read_text(encoding="utf-8"), closure, audits
    )
    with tempfile.NamedTemporaryFile(
        prefix="lakefile.subgroup57-", suffix=".toml", dir=lean, delete=False
    ) as temporary:
        config = Path(temporary.name)
    config.write_text(focused, encoding="utf-8")
    atexit.register(config.unlink, missing_ok=True)
    os.environ.update(
        CRYPTOPALS_LEAN_CONFIG=str(config),
        LEAN_NUM_THREADS="2",
        LAKE_ARTIFACT_CACHE="false",
        LAKE_RESTORE_ARTIFACTS="false",
        LAKE_CACHE_DIR="",
    )
    if args.refresh:
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/build_lean_serial.py"),
                "--strategy",
                "dfs",
                *audits,
            ],
            cwd=ROOT,
            check=True,
        )
    lake = lake_path(None)
    fresh = invoke(lake, audits, check_only=True)
    if fresh.returncode:
        raise RuntimeError(
            "Stale subgroup targets; rerun with --refresh\n"
            + (fresh.stdout + fresh.stderr)[-2500:]
        )
    expected, artifacts, setup = [], {}, None
    for module, audit in zip(MODULES, audits, strict=True):
        names = re.findall(
            r"^theorem (\w+)",
            (lean / f"{module}.lean").read_text(encoding="utf-8"),
            re.M,
        )
        printed = re.findall(
            r"^#print axioms (\S+)$",
            (lean / f"{audit}.lean").read_text(encoding="utf-8"),
            re.M,
        )
        assert printed == [f"Cryptopals.{module}.{name}" for name in names]
        expected.extend(printed)
        setup = json.loads((lean / f".lake/build/ir/{audit}.setup.json").read_text())
        artifacts.update(setup["importArts"])
    assert len(expected) == len(set(expected))
    work = ROOT / "outputs/research/subgroup57"
    work.mkdir(parents=True, exist_ok=True)
    source = work / "FocusedSubgroup57Audit.lean"
    source.write_text(
        "".join(f"import {name}\n" for name in MODULES)
        + "\n"
        + "".join(f"#print axioms {name}\n" for name in expected),
        encoding="utf-8",
    )
    setup.update(name=source.stem, importArts=artifacts)
    setup_path = work / "FocusedSubgroup57Audit.setup.json"
    setup_path.write_text(json.dumps(setup), encoding="utf-8")
    result = subprocess.run(
        [
            str(Path(lake).with_name("lean.exe" if os.name == "nt" else "lean")),
            "-M",
            "2048",
            str(source),
            "--setup",
            str(setup_path),
        ],
        cwd=lean,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    (work / "focused-axioms.log").write_text(
        result.stdout + result.stderr, encoding="utf-8"
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-4000:])
    found = DEPENDENCIES.findall(result.stdout)
    assert [name for name, _ in found] == expected
    used = {
        name: sorted(v.strip() for v in values.split(",") if v.strip())
        for name, values in found
    }
    assert all(set(values) <= ALLOWED_AXIOMS for values in used.values())
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == value
        for name, value in pins.items()
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "toolchain": (lean / "lean-toolchain").read_text().strip(),
        "memoryCapMiB": 2048,
        "memoryCapScope": "Three new source/audit pairs and combined endpoint query; "
        "retained dependency target caps are unchanged",
        "theorems": len(expected),
        "localDependencyModules": len(closure),
        "lakeFreshnessChecked": True,
        "sourceSha256": pins,
        "theoremNames": expected,
        "axiomDependencies": used,
        "focusedConfigurationSha256": sha256(config.read_bytes()).hexdigest(),
        "scope": "Byte comparison, injective encoding, incremental first-match scans, "
        "computed factor/seed plan, and generic manual Euclid/inverse correctness. "
        "Full manual CRT and end-to-end ideal-tag probability remain open.",
        "completeChallenge57Certified": False,
    }
    (ROOT / "docs/benchmarks/subgroup57-source-proofs.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(f"PASS {len(expected)} exact subgroup source endpoints; standard axioms only")


if __name__ == "__main__":
    entrypoint(main)
