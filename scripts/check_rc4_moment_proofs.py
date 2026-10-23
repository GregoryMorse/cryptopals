"""Audit RC4 score-moment proofs, including conditional calibration rejection.

The total bound assumes a population interior that is still unproved for
actual RC4. Sampled guard acceptance cannot discharge that assumption.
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
from check_proofs import ALLOWED_AXIOMS, DEPENDENCIES

AUDITS = (
    "AuditSet7RC4ScoreMoment",
    "AuditSet7RC4ScoreMomentJoint",
    "AuditSet7RC4ScoreMomentAttack",
    "AuditSet7RC4ScoreMomentReference",
    "AuditSet7RC4ScoreMomentTotalTail",
    "AuditSet7RC4ScoreMomentTotal",
    "AuditSet7RC4ScoreMomentKeyspace",
)

HOST_AUDITS = (
    "AuditSet7RC4ReferencePowerLoop",
    "AuditSet7RC4ReferenceHistogramLoop",
    "AuditSet7RC4MomentCalibrationHost",
    "AuditSet7RC4MomentCalibrationDecision",
    "AuditRC4HostMargin56",
    "AuditRC4FixedTableGuard56",
    "AuditRC4HostResult56",
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory-mib", type=int, default=2304)
    parser.add_argument(
        "--host", action="store_true", help="include complete host-release refinement"
    )
    parser.add_argument(
        "--refresh", action="store_true", help="refresh stale targets serially"
    )
    options = parser.parse_args()
    memory = options.memory_mib
    if memory <= 0:
        parser.error("--memory-mib must be positive")
    lean = ROOT / "lean"
    lake = lake_path(None)
    audits = (*AUDITS, *HOST_AUDITS) if options.host else AUDITS
    focused_configuration = None
    source_hashes = {}
    if options.host:
        from check_curve_order59_remote import focused_configuration as focus

        # Keep Lake's scheduler live while serializing compiler processes;
        # preserve project-local artifacts for the exact endpoint audit.
        os.environ.update(
            {
                "LEAN_NUM_THREADS": "2",
                "LAKE_ARTIFACT_CACHE": "false",
                "LAKE_RESTORE_ARTIFACTS": "false",
                "LAKE_CACHE_DIR": "",
            }
        )
        modules, _ = dependency_order(list(audits))
        source_names = [f"lean/{name.replace('.', '/')}.lean" for name in modules]
        source_names.extend(
            ["lean/lakefile.toml", "lean/lake-manifest.json", "lean/lean-toolchain"]
        )
        source_hashes = {
            name: sha256((ROOT / name).read_bytes()).hexdigest()
            for name in source_names
        }
        focused_configuration = focus(
            (lean / "lakefile.toml").read_text(encoding="utf-8"),
            modules,
            list(audits),
        )
        with tempfile.NamedTemporaryFile(
            prefix="lakefile.rc4-host56-",
            suffix=".toml",
            dir=lean,
            delete=False,
        ) as temporary:
            configuration = Path(temporary.name)
        configuration.write_text(focused_configuration, encoding="utf-8")
        atexit.register(configuration.unlink, missing_ok=True)
        os.environ["CRYPTOPALS_LEAN_CONFIG"] = str(configuration)
    if options.refresh:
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
    print(f"CHECK Lake freshness for {len(audits)} RC4 audit targets", flush=True)
    current = invoke(lake, list(audits), check_only=True)
    if current.returncode:
        raise RuntimeError(
            "RC4 moment artifacts are stale. First run: "
            "python scripts/check_rc4_moment_proofs.py --refresh"
            + (" --host" if options.host else "")
            + "\n"
            + (current.stdout + current.stderr)[-2000:]
        )

    expected, imports, arts = [], [], {}
    for name in audits:
        source = (lean / f"{name}.lean").read_text(encoding="utf-8")
        expected.extend(re.findall(r"^#print axioms (\S+)$", source, re.MULTILINE))
        imports.extend(re.findall(r"^import (\S+)$", source, re.MULTILINE))
        setup = json.loads(
            (lean / ".lake/build/ir" / f"{name}.setup.json").read_text(encoding="utf-8")
        )
        arts.update(setup["importArts"])
    if not expected or len(expected) != len(set(expected)):
        raise RuntimeError("Each public theorem must occur exactly once in the audit")
    declared = []
    for name in dict.fromkeys(imports):
        source = (lean / f"{name}.lean").read_text(encoding="utf-8")
        declared.extend(
            f"Cryptopals.{name}.{theorem}"
            for theorem in re.findall(r"^theorem (\w+)", source, re.MULTILINE)
        )
    if len(declared) != len(set(declared)) or set(expected) != set(declared):
        raise RuntimeError("Public theorem/audit coverage differs")

    output = ROOT / "outputs/benchmarks"
    output.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["LEAN_PATH"] = os.pathsep.join(
        str(path)
        for path in (
            lean / ".lake/build/lib/lean",
            *(lean / ".lake/packages").glob("*/.lake/build/lib/lean"),
        )
    )
    compiler = Path(lake).with_name("lean.exe" if os.name == "nt" else "lean")
    with tempfile.TemporaryDirectory(
        prefix="rc4-moment-audit-", dir=output
    ) as temporary:
        folder = Path(temporary)
        module = "FocusedRC4MomentAudit"
        source_path = folder / f"{module}.lean"
        source_path.write_text(
            "".join(f"import {name}\n" for name in dict.fromkeys(imports))
            + "\n"
            + "".join(f"#print axioms {name}\n" for name in expected),
            encoding="utf-8",
        )
        setup.update(name=module, importArts=arts)
        setup_path = folder / f"{module}.setup.json"
        setup_path.write_text(json.dumps(setup), encoding="utf-8")
        result = subprocess.run(
            [
                str(compiler),
                "-M",
                str(memory),
                str(source_path),
                "--setup",
                str(setup_path),
            ],
            cwd=lean,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode:
            raise RuntimeError((result.stdout + result.stderr)[-8000:])
        found = DEPENDENCIES.findall(result.stdout)
        if [name for name, _ in found] != expected:
            raise RuntimeError("Missing or unexpected axiom audit output")
        dependency_map = {}
        for name, dependencies in found:
            used = {value.strip() for value in dependencies.split(",") if value.strip()}
            if unexpected := used - ALLOWED_AXIOMS:
                raise RuntimeError(
                    f"{name} uses unapproved axioms: {sorted(unexpected)}"
                )
            dependency_map[name] = sorted(used)

    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "toolchain": (lean / "lean-toolchain").read_text(encoding="utf-8").strip(),
        "passed": True,
        "lakeFreshnessChecked": True,
        "theorems": len(found),
        "theoremNames": expected,
        "memoryCapMiB": memory,
        "allowedAxioms": sorted(ALLOWED_AXIOMS),
        "axiomDependencies": dependency_map,
        "auditSourceSha256": {
            f"lean/{name}.lean": sha256(
                (lean / f"{name}.lean").read_bytes()
            ).hexdigest()
            for name in audits
        },
        "directImportSourceSha256": {
            f"lean/{name}.lean": sha256(
                (lean / f"{name}.lean").read_bytes()
            ).hexdigest()
            for name in dict.fromkeys(imports)
        },
        "scope": "Exact rounded weights and histogram guards, actual uniform-key RC4 "
        "sampling, false qualification <= 2^-130, and under explicit unproved "
        "population interior: calibration rejection <= 2^-130 and total wrong, "
        "no-margin or rejection < 2^-128. The 1,020 exact keyspace inequalities "
        "are proved sufficient for that interior, not proved for RC4. "
        "The population interior, literal AST/compiler correctness, "
        "and OS entropy are not certified.",
        "unconditionalFailureBoundCertified": False,
    }
    if options.host:
        if any(
            sha256((ROOT / name).read_bytes()).hexdigest() != expected_hash
            for name, expected_hash in source_hashes.items()
        ):
            raise RuntimeError("RC4 proof sources changed during the build/audit")
        report.update(
            sourceSha256=source_hashes,
            localDependencyModules=len(modules),
            originalConfigurationSha256=sha256(
                (lean / "lakefile.toml").read_bytes()
            ).hexdigest(),
            focusedConfigurationSha256=sha256(
                focused_configuration.encode()
            ).hexdigest(),
            configurationScope=(
                "Complete local dependency closure and retained library entries "
                "unchanged; separate generated configuration omits unrelated "
                "registrations and changes default targets only"
            ),
            populationHypothesis="RC4ScoreMomentTotal.H_RC4",
            threadsPerCompiler=2,
            sharedArtifactCacheEnabled=False,
            populationHypothesisProved=False,
            conditionalTotalFailureBound="3*2^-130 < 2^-128",
            hostScope=(
                "Actual histogram folds, manual integer first-maximum and "
                "runner-up scans, fixed-table guard, calibration rejection "
                "and whole-cookie release; fixed official sample budget"
            ),
        )
    filename = (
        "rc4-host56-proofs.json" if options.host else "rc4-score-moment-proofs.json"
    )
    for folder in (output, ROOT / "docs/benchmarks"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / filename).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(f"PASS: {len(found)} RC4 moment theorems; standard axioms only; -M{memory}")


if __name__ == "__main__":
    entrypoint(main)
