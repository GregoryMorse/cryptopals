"""Run a source-pinned RC4 proof snapshot on the provisioned Linux host.

Only source/configuration files enter the snapshot. Mathlib's pinned build
cache is reused from the completed curve-order job; every local RC4 module
is built in a clean directory. The shared compiler wrapper bounds concurrency.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import resource
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from check_curve_order59_remote import (
    COMPILER_MEMORY_MIB,
    JOBS,
    TOOLCHAIN,
    compiler_environment,
)

ROOT = Path(__file__).resolve().parents[1]
UTC = timezone.utc  # noqa: UP017 -- the remote host runs Python 3.9.
ALLOWED = {"Classical.choice", "Quot.sound", "propext"}
PRINTED = re.compile(
    r"'([^']+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])"
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify() -> dict:
    snapshot = json.loads((ROOT / "rc4-host56-snapshot.json").read_text())
    assert snapshot["toolchain"] == TOOLCHAIN
    for name, expected in {**snapshot["files"], **snapshot["generatedFiles"]}.items():
        path = ROOT / name
        assert path.resolve().is_relative_to(ROOT.resolve()), name
        assert digest(path) == expected, name
    return snapshot


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", required=True, type=Path)
    args = parser.parse_args()
    snapshot = verify()
    assert platform.system() == "Linux"
    assert not (ROOT / "lean/.lake/build").exists()
    dependency_manifest = args.packages.parent.parent / "lake-manifest.json"
    assert digest(dependency_manifest) == digest(ROOT / "lean/lake-manifest.json")
    (ROOT / "lean/.lake").mkdir()
    (ROOT / "lean/.lake/packages").symlink_to(args.packages, target_is_directory=True)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(max(soft, 65536), hard), hard))
    environment, lake = compiler_environment(ROOT)
    output = ROOT / "docs/benchmarks"
    output.mkdir(parents=True)
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": False,
        "toolchain": TOOLCHAIN,
        "platform": platform.platform(),
        "logicalCpus": os.cpu_count(),
        "compilerConcurrencyLimit": JOBS,
        "memoryCapMiB": COMPILER_MEMORY_MIB,
        "threadsPerCompiler": 2,
        "allocationPolicy": (
            "Large Linux host ceiling; the three new source modules separately "
            "passed local 2048 MiB checks. No RC4-specific 2 GiB failure is claimed."
        ),
        "localDependencyModules": len(snapshot["modules"]),
        "sourceSnapshotSha256": digest(ROOT / "rc4-host56-snapshot.json"),
        "sourceSha256": snapshot["files"],
        "originalConfigurationSha256": digest(ROOT / "lean/lakefile.toml"),
        "focusedConfigurationSha256": digest(ROOT / "lean/lakefile.rc4-host56.toml"),
        "relaxedCertificateScheduling": snapshot.get(
            "relaxedCertificateScheduling", {}
        ),
        "configurationScope": (
            "Complete original source closure is built explicitly; only unrelated "
            "registrations/default targets and declared certificate scheduling "
            "edges are changed. Imports, roots, globs and compiler options remain."
        ),
        "stages": [],
        "populationHypothesis": "RC4ScoreMomentTotal.H_RC4",
        "populationHypothesisProved": False,
        "conditionalTotalFailureBound": "3*2^-130 < 2^-128",
        "unconditionalFailureBoundCertified": False,
        "scope": (
            "Clean source build and exact RC4 moment/host axiom audit; "
            "not the repository-wide generated audit or a proof of H_RC4"
        ),
    }
    commands = (
        (
            "cleanFocusedBuild",
            [
                str(lake),
                "--file",
                "lakefile.rc4-host56.toml",
                "--fail-fast",
                "build",
                *snapshot["modules"],
            ],
        ),
        (
            "lakeFreshnessCheck",
            [
                str(lake),
                "--file",
                "lakefile.rc4-host56.toml",
                "--no-build",
                "--fail-fast",
                "build",
                *snapshot["modules"],
            ],
        ),
    )
    for stage, command in commands:
        print("STAGE", stage, flush=True)
        result = subprocess.run(command, cwd=ROOT / "lean", env=environment)
        report["stages"].append({"name": stage, "exitCode": result.returncode})
        (output / "rc4-host56-clean-build.json").write_text(
            json.dumps(report, indent=2) + "\n"
        )
        if result.returncode:
            raise RuntimeError(f"RC4 proof gate failed: {stage}")
    print("STAGE exactEndpointAudit", flush=True)
    environment["LEAN_PATH"] = os.pathsep.join(
        [
            str(ROOT / "lean/.lake/build/lib/lean"),
            *(
                str(p)
                for p in sorted(
                    (ROOT / "lean/.lake/packages").glob("*/.lake/build/lib/lean")
                )
            ),
        ]
    )
    result = subprocess.run(
        [
            str(lake.with_name("lean")),
            f"-M{COMPILER_MEMORY_MIB}",
            "RC4Host56CombinedAudit.lean",
        ],
        cwd=ROOT / "lean",
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    (ROOT / "endpoint-audit.log").write_text(
        result.stdout + result.stderr, encoding="utf-8"
    )
    assert result.returncode == 0, (result.stdout + result.stderr)[-4000:]
    found = PRINTED.findall(result.stdout)
    assert [name for name, _ in found] == snapshot["expected"]
    dependencies = {}
    for name, values in found:
        used = {value.strip() for value in values.split(",") if value.strip()}
        assert used <= ALLOWED, (name, used)
        dependencies[name] = sorted(used)
    verify()
    assert all(
        (
            ROOT / "lean/.lake/build/lib/lean" / (name.replace(".", "/") + ".olean")
        ).is_file()
        for name in snapshot["modules"]
    )
    report.update(
        passed=True,
        completedAtUtc=datetime.now(UTC).isoformat(),
        theorems=len(found),
        lakeFreshnessChecked=True,
    )
    report["stages"].append({"name": "exactEndpointAudit", "exitCode": 0})
    (output / "rc4-host56-clean-build.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    audit = {
        **report,
        "sourceSha256": snapshot["files"],
        "theoremNames": snapshot["expected"],
        "axiomDependencies": dependencies,
    }
    (output / "rc4-host56-proofs.json").write_text(json.dumps(audit, indent=2) + "\n")
    print(f"PASS clean source build and {len(found)} exact RC4 endpoints", flush=True)


if __name__ == "__main__":
    main()
