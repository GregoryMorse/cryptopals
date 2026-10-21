"""Generate and kernel-check official Challenge 66 scan-acceptance receipts."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_fault66_full_runs import check_audit, compile_lean, register_sources

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
RECEIPT = ROOT / "docs/benchmarks/fault66-official-probes.json"
SECRET = 0xD3A5B79D
BITS = [(SECRET >> index) & 1 for index in reversed(range(31))]


def lean_bits(bits: list[int]) -> str:
    return "[" + ", ".join("true" if bit else "false" for bit in bits) + "]"


def lean_bool(bit: int) -> str:
    return "true" if bit else "false"


def source_map(stage: int) -> dict[Path, str]:
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))["stages"][stage]
    x, target, actual = receipt["x"], receipt["targeted"], receipt["bit"]
    if actual != 1 - target or actual != BITS[stage]:
        raise ArithmeticError(f"inconsistent stage {stage} receipt")
    tag = f"stage{stage:02d}"
    name = f"ConcreteFault66AcceptedStage{stage:02d}"
    full = f"Cryptopals.ConcreteFault66FullRunStage{stage:02d}"
    lift = f"Cryptopals.ConcreteFault66CanonicalLiftStage{stage:02d}"
    classifier = f"Cryptopals.ConcreteFault66ClassifierStage{stage:02d}"
    known = lean_bits(BITS[:stage])
    source = "\n".join([
        f"import ConcreteFault66CanonicalLiftStage{stage:02d}",
        f"import ConcreteFault66ClassifierStage{stage:02d}",
        f"import ConcreteFault66FullRunStage{stage:02d}",
        "import Fault66OfficialSchedule",
        "",
        f"/-! Discharge the official indexed-scan premise at {tag}. -/",
        f"namespace Cryptopals.{name}",
        "open Cryptopals.FaultOracle",
        "open Cryptopals.ConcreteFault66Inference",
        "open Cryptopals.ConcreteFault66CurveProbe",
        "",
        "set_option maxRecDepth 100000 in",
        "set_option maxHeartbeats 0 in",
        "theorem accepted :",
        "    indexedProbe canonicalPointFromX",
        f"      (fun candidate => classify fault candidate (officialKnown {stage}))",
        "      (fun candidate => oracle fault candidate candidate officialOracleBits)",
        f"      (officialWitness {stage}) = some (officialActual {stage}) := by",
        f"  have hx : officialWitness {stage} = {x} := by decide",
        f"  have hk : officialKnown {stage} = {known} := by decide",
        f"  have hb : officialOracleBits = {full}.bits := by decide",
        f"  have ha : officialActual {stage} = {lean_bool(actual)} := by decide",
        f"  have hp : canonicalPointFromX (officialWitness {stage}) =",
        f"      some {tag}_point := by",
        "    rw [hx]",
        f"    exact {lift}.lift",
        f"  have ht : classify fault {tag}_point (officialKnown {stage}) =",
        f"      some {lean_bool(target)} := by",
        "    rw [hk]",
        f"    exact {classifier}.{tag}_classified",
        f"  have hc : oracle fault {tag}_point {tag}_point",
        "      officialOracleBits = true := by",
        "    rw [hb]",
        f"    exact {full}.oracle_clear",
        "  have result := indexed_probe_of_accepted canonicalPointFromX",
        f"    (fun candidate => classify fault candidate (officialKnown {stage}))",
        "    (fun candidate => oracle fault candidate candidate officialOracleBits)",
        f"    (officialWitness {stage}) {tag}_point {lean_bool(target)} hp ht hc",
        "  rw [ha]",
        f"  simpa only [Bool.not_{'false' if target == 0 else 'true'}] using result",
        "",
        f"end Cryptopals.{name}",
        "",
    ])
    audit = "\n".join([
        f"import {name}",
        "",
        f"#print axioms Cryptopals.{name}.accepted",
        "",
    ])
    return {
        LEAN / f"{name}.lean": source,
        LEAN / f"AuditSet8{name}.lean": audit,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, choices=range(30), default=0)
    parser.add_argument("--through", type=int, choices=range(30), required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--no-register", action="store_true")
    parser.add_argument("--register-only", action="store_true",
                        help="register previously checked accepted receipts")
    args = parser.parse_args()
    if args.start > args.through:
        parser.error("--start must not exceed --through")
    if args.register_only and (args.write or args.no_register):
        parser.error("--register-only requires existing sources and registration")
    env = os.environ.copy()
    user_elan = Path.home() / ".elan"
    if user_elan.is_dir():
        env["ELAN_HOME"] = str(user_elan)
    lean_binary = subprocess.run(
        ["elan", "which", "lean"], cwd=LEAN, env=env,
        capture_output=True, text=True, encoding="utf-8", check=True,
    ).stdout.strip()
    packages = LEAN / ".lake/packages"
    paths = sorted(packages.glob("*/.lake/build/lib/lean"))
    paths.append(LEAN / ".lake/build/lib/lean")
    env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
    for stage in range(args.start, args.through + 1):
        sources = source_map(stage)
        for path, source in sources.items():
            if args.write:
                path.write_text(source, encoding="utf-8")
            elif not path.is_file() or path.read_text(encoding="utf-8") != source:
                raise RuntimeError(f"stale or missing acceptance receipt: {path}")
        source_path, audit_path = sources
        if args.register_only:
            for path in sources:
                olean = LEAN / ".lake/build/lib/lean" / f"{path.stem}.olean"
                if (not olean.is_file() or
                        path.stat().st_mtime_ns > olean.stat().st_mtime_ns):
                    raise RuntimeError(f"unchecked module: {path.name}")
            count = 1
        else:
            compile_lean(source_path, env, lean_binary)
            count = check_audit(
                audit_path, compile_lean(audit_path, env, lean_binary)
            )
        added = 0 if args.no_register else register_sources(sources)
        print(
            f"stage {stage:02d}: accepted scan and {count} axiom endpoint"
            f" checked; {added} Lake targets registered", flush=True,
        )


if __name__ == "__main__":
    main()
