"""Build and audit the parameterized LLL mathematics using the pinned Lake toolchain."""

from __future__ import annotations

import json
import os
import re
import tempfile
import tomllib
from pathlib import Path

from build_lean_serial import ARTIFACTS, LEAN, ROOT, build_frontiers, dependency_order, lake_path
from check_mathematical_proofs import mathematics_configuration
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


AUDITS = {
    "AuditLllParameterFull": "lll-parameter-full-proofs.json",
    "AuditLllQualitySlack": "lll-quality-slack62-proofs.json",
    "AuditLllQualitySharp": "lll-quality-sharp62-proofs.json",
    "AuditLllSourceQuality": "lll-source-quality62-proofs.json",
}
MEMORY_MIB = 2048


def focused_configuration(closure: list[str]) -> str:
    source = (LEAN / "lakefile.toml").read_text(encoding="utf-8")
    registered = {lib["name"] for lib in tomllib.loads(source)["lean_lib"]}
    for module in sorted(set(closure) - registered):
        source += f'\n[[lean_lib]]\nname = "{module}"\n'
    profile = mathematics_configuration(source, closure, list(AUDITS))
    return re.sub(
        r"^weakLeanArgs\s*=.*$",
        'weakLeanArgs = ' + json.dumps(["-M", str(MEMORY_MIB)]),
        profile,
        flags=re.MULTILINE,
    )


def checked_axioms() -> dict[str, list[str]]:
    benchmark = ROOT / "docs/benchmarks"
    result: dict[str, list[str]] = {}
    for audit, receipt_name in AUDITS.items():
        receipt = json.loads((benchmark / receipt_name).read_text(encoding="utf-8"))
        expected = receipt["theoremNames"]
        trace = json.loads((ARTIFACTS / f"{audit}.trace").read_text(encoding="utf-8"))
        reports = [
            report
            for entry in trace["log"]
            if entry["level"] == "info"
            for report in DEPENDENCIES.findall(entry["message"])
        ]
        if [name for name, _ in reports] != expected:
            raise RuntimeError(f"{audit} did not report its exact Lean theorem names")
        for name, raw in reports:
            axioms = sorted(part.strip() for part in raw.split(",") if part.strip())
            if name in result or not set(axioms) <= ALLOWED_AXIOMS:
                raise RuntimeError(f"Unexpected axiom report for {name}: {axioms}")
            result[name] = axioms
    return result


def main() -> None:
    audits = list(AUDITS)
    closure, _ = dependency_order(audits)
    configuration = focused_configuration(closure)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=LEAN, prefix="lakefile.lll-quality-", suffix=".toml",
        delete=False,
    ) as handle:
        profile = Path(handle.name)
        handle.write(configuration)
    os.environ.update(
        CRYPTOPALS_LEAN_CONFIG=str(profile),
        LEAN_NUM_THREADS="2",
        LAKE_ARTIFACT_CACHE="false",
        LAKE_RESTORE_ARTIFACTS="false",
        LAKE_CACHE_DIR="",
    )
    try:
        print(f"Checking {len(audits)} LLL audit targets across {len(closure)} local modules", flush=True)
        build_frontiers(lake_path(None), audits, set(closure))
        axioms = checked_axioms()
    finally:
        profile.unlink(missing_ok=True)
    print(json.dumps({
        "passed": True,
        "toolchain": (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip(),
        "localModules": len(closure),
        "auditTargets": audits,
        "checkedExactNames": len(axioms),
        "leanMemoryMiB": MEMORY_MIB,
        "axiomDependencies": axioms,
    }))


if __name__ == "__main__":
    main()
