"""Record source-matched isolated Lean measurements for RC4 total calibration."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint

MODULES = (
    "RC4ScoreMomentTotalTail",
    "RC4ScoreMomentTotal",
    "RC4ScoreMomentKeyspace",
)


def main() -> None:
    focused = json.loads(
        (ROOT / "docs/benchmarks/rc4-score-moment-proofs.json").read_text(
            encoding="utf-8"
        )
    )
    if not focused["passed"] or focused["theorems"] != len(focused["theoremNames"]):
        raise RuntimeError("Run the focused RC4 moment axiom audit first")

    measurements = {}
    hashes = {}
    public = []
    for name in MODULES:
        root = ROOT / "lean" / f"{name}.lean"
        scratch = ROOT / "outputs/research/rc4-moment" / f"{name}.lean"
        compiled = scratch.with_name(f"{name}-compile.json")
        source_hash = sha256(root.read_bytes()).hexdigest()
        if sha256(scratch.read_bytes()).hexdigest() != source_hash:
            raise RuntimeError(f"Research and integrated sources differ: {name}")
        measurement = json.loads(compiled.read_text(encoding="utf-8"))
        if not (
            measurement["returncode"] == 0
            and measurement["memoryCapMiB"] == 2048
            and measurement["sourceSha256"] == source_hash
        ):
            raise RuntimeError(f"Missing source-matched 2048 MiB compile: {name}")
        if focused["directImportSourceSha256"][f"lean/{name}.lean"] != source_hash:
            raise RuntimeError(f"Focused axiom audit is stale: {name}")
        names = [
            f"Cryptopals.{name}.{theorem}"
            for theorem in re.findall(
                r"^theorem (\w+)", root.read_text(encoding="utf-8"), re.MULTILINE
            )
        ]
        if not names or any(
            theorem not in focused["axiomDependencies"] for theorem in names
        ):
            raise RuntimeError(f"Missing theorem in focused audit: {name}")
        public.extend(names)
        hashes[f"lean/{name}.lean"] = source_hash
        measurements[name] = measurement

    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "toolchain": focused["toolchain"],
        "scope": "Conditional total RC4 calibration rejection and exact-keyspace "
        "implication. The actual keyspace inequalities are unproved.",
        "modules": list(MODULES),
        "publicTheorems": len(public),
        "sourceSha256": hashes,
        "compilerMeasurements": measurements,
        "axiomDependencies": {
            name: focused["axiomDependencies"][name] for name in public
        },
        "unconditionalFailureBoundCertified": False,
    }
    for folder in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "rc4-score-moment-total-isolated.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"PASS: {len(MODULES)} source-matched 2048 MiB RC4 total modules; "
        f"{len(public)} audited theorems"
    )


if __name__ == "__main__":
    entrypoint(main)
