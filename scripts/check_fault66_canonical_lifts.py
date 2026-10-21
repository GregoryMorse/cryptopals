"""Generate and kernel-check the 30 official canonical point lifts."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from Python.Set8.elliptic_curve import FIELD, WEIERSTRASS
from check_fault66_full_runs import check_audit, compile_lean, register_sources

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
RECEIPT = ROOT / "docs/benchmarks/fault66-official-probes.json"


def source_map(stage: int) -> dict[Path, str]:
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))["stages"][stage]
    x = receipt["x"]
    point = WEIERSTRASS.point_from_x(x)
    if point is None or point[0] != x or point[1] > FIELD - point[1]:
        raise ArithmeticError(f"stage {stage} has no canonical lift")
    y = point[1]
    tag = f"stage{stage:02d}"
    name = f"ConcreteFault66CanonicalLiftStage{stage:02d}"
    source = "\n".join([
        "import Fault66CanonicalPoint",
        "import ConcreteFault66CurveProbe",
        "",
        f"/-! Canonical point-lift certificate for {tag}. -/",
        f"namespace Cryptopals.{name}",
        "open Cryptopals.ConcreteCurve",
        "open Cryptopals.ConcreteFault66CurveProbe",
        "open Cryptopals.FaultOracle",
        "",
        "set_option maxRecDepth 100000 in",
        "set_option maxHeartbeats 0 in",
        f"theorem lift : canonicalPointFromX {x} = some {tag}_point := by",
        f"  let y : F := {y}",
        f"  have square : y * y = ({x} : F) ^ 3 -",
        f"      95051 * ({x} : F) + 11279326 := by",
        "    decide +kernel",
        "  have minimal : y.val ≤ (-y).val := by decide",
        f"  have onCurve : (curve 11279326).Equation {x} y :=",
        f"    ((curve 11279326).equation_iff {x} y).mpr (by decide +kernel)",
        "  calc",
        f"    canonicalPointFromX {x} = some (.some {x} y",
        "        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=",
        f"      canonical_point_from_x_of_square {x} y square minimal onCurve",
        f"    _ = some {tag}_point := by rfl",
        "",
        f"end Cryptopals.{name}",
        "",
    ])
    audit = "\n".join([
        f"import {name}",
        "",
        f"#print axioms Cryptopals.{name}.lift",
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
                        help="register already checked source and olean files")
    args = parser.parse_args()
    if args.start > args.through:
        parser.error("--start must not exceed --through")
    if args.register_only and (args.write or args.no_register):
        parser.error("--register-only requires existing sources and registration")
    if args.register_only:
        generic = [
            "Fault66CanonicalRoot", "AuditFault66CanonicalRoot",
            "Fault66CanonicalPoint", "AuditFault66CanonicalPoint",
            "ConcreteFault66RecoveryGoal", "AuditConcreteFault66RecoveryGoal",
        ]
        generic_paths = [LEAN / f"{name}.lean" for name in generic]
        for path in generic_paths:
            olean = LEAN / ".lake/build/lib/lean" / f"{path.stem}.olean"
            if (not path.is_file() or not olean.is_file() or
                    path.stat().st_mtime_ns > olean.stat().st_mtime_ns):
                raise RuntimeError(f"unchecked generic module: {path.name}")
        print(f"{register_sources({path: '' for path in generic_paths})} "
              "generic Lake targets registered", flush=True)
    env = os.environ.copy()
    lean_binary = ""
    if not args.register_only:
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
                raise RuntimeError(f"stale or missing lift certificate: {path}")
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
            f"stage {stage:02d}: canonical lift and {count} axiom endpoint"
            f" checked; {added} Lake targets registered", flush=True,
        )


if __name__ == "__main__":
    main()
