"""Compose checked Challenge 66 accepted probes into the recovery theorem."""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

from check_fault66_full_runs import check_audit, compile_lean, register_sources

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "lean/ConcreteFault66AcceptedBridge.lean"
AUDIT = ROOT / "lean/AuditConcreteFault66AcceptedBridge.lean"


def render(through: int) -> tuple[str, str]:
    lines = [
        *(f"import ConcreteFault66AcceptedStage{index:02d}"
          for index in range(through + 1)),
        "import ConcreteFault66RecoveryGoal",
        "",
        "/-! Every imported theorem proves the real point lift, branch",
        "classifier, and complete no-fault oracle at one official witness. -/",
        "namespace Cryptopals.ConcreteFault66AcceptedBridge",
        "open Cryptopals.FaultOracle",
        "open Cryptopals.ConcreteFault66Inference",
        "open Cryptopals.ConcreteFault66Public",
        "open Cryptopals.ConcreteCurve",
        "",
        "theorem accepted_through (stage : Nat) (inside : stage ≤ "
        f"{through}) :",
        "    indexedProbe canonicalPointFromX",
        "      (fun candidate => classify fault candidate (officialKnown stage))",
        "      (fun candidate => oracle fault candidate candidate officialOracleBits)",
        "      (officialWitness stage) = some (officialActual stage) := by",
        "  interval_cases stage",
        *(f"  · exact Cryptopals.ConcreteFault66AcceptedStage{index:02d}.accepted"
          for index in range(through + 1)),
        "",
    ]
    audit = [
        "import ConcreteFault66AcceptedBridge",
        "",
        "#print axioms Cryptopals.ConcreteFault66AcceptedBridge.accepted_through",
    ]
    if through == 29:
        lines += [
            "/-- The official deterministic fixture's entire finite scan,",
            "    final public-bit test, and exact scalar are proved together. -/",
            "theorem official_recovery :",
            "    ∃ cursor,",
            "      indexedRecover canonicalPointFromX",
            "        (fun stage candidate => classify fault candidate (officialKnown stage))",
            "        (fun candidate => oracle fault candidate candidate officialOracleBits)",
            "        (2 ^ 20) 30 0 2 =",
            "          some (officialTargets.map (fun targeted => !targeted), cursor) ∧",
            "      cursor ≤ officialWitness 30 + 1 ∧",
            "      finalBitFromPublic challenge60BasePoint",
            "        (coefficient 1 (officialTargets.map (fun targeted => !targeted)))",
            "        officialPublic = some true ∧",
            "      2 * coefficient 1 (officialTargets.map (fun targeted => !targeted)) + 1 =",
            "        0xD3A5B79D := by",
            "  exact Cryptopals.ConcreteFault66RecoveryGoal.official_recovery_of_accepted_receipts",
            "    canonicalPointFromX",
            "      (fun stage inside => accepted_through stage (by omega))",
            "",
        ]
        audit += [
            "#print axioms Cryptopals.ConcreteFault66AcceptedBridge.official_recovery",
        ]
    lines += ["end Cryptopals.ConcreteFault66AcceptedBridge", ""]
    audit.append("")
    return "\n".join(lines), "\n".join(audit)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", type=int, choices=range(30), required=True)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--verify", action="store_true",
                        help="kernel-check the bridge and its axiom audit")
    parser.add_argument("--no-register", action="store_true",
                        help="avoid Lakefile edits during concurrent checks")
    args = parser.parse_args()
    source, audit = render(args.through)
    if args.check:
        if TARGET.read_text(encoding="utf-8") != source:
            raise SystemExit("stale accepted bridge")
        if AUDIT.read_text(encoding="utf-8") != audit:
            raise SystemExit("stale accepted bridge audit")
    else:
        TARGET.write_text(source, encoding="utf-8")
        AUDIT.write_text(audit, encoding="utf-8")
    if args.verify:
        lean_dir = ROOT / "lean"
        env = os.environ.copy()
        user_elan = Path.home() / ".elan"
        if user_elan.is_dir():
            env["ELAN_HOME"] = str(user_elan)
        lean_binary = subprocess.run(
            ["elan", "which", "lean"], cwd=lean_dir, env=env,
            capture_output=True, text=True, encoding="utf-8", check=True,
        ).stdout.strip()
        packages = lean_dir / ".lake/packages"
        paths = sorted(packages.glob("*/.lake/build/lib/lean"))
        paths.append(lean_dir / ".lake/build/lib/lean")
        env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
        compile_lean(TARGET, env, lean_binary)
        count = check_audit(AUDIT, compile_lean(AUDIT, env, lean_binary))
        added = 0 if args.no_register else register_sources(
            {TARGET: source, AUDIT: audit}
        )
        print(f"{count} axiom endpoints checked; {added} Lake targets registered")
    print(f"accepted bridge through stage {args.through} current")


if __name__ == "__main__":
    main()
