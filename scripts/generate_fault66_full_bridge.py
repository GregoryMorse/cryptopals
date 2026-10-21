"""Compose all completed Challenge 66 full-run stages with the fixture bits."""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

from check_fault66_full_runs import check_audit, compile_lean, register_sources

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "lean/ConcreteFault66FullRunBridge.lean"
AUDIT = ROOT / "lean/AuditConcreteFault66FullRunBridge.lean"


def render(through: int) -> str:
    lines = [
        *(f"import ConcreteFault66FullRunStage{index:02d}"
          for index in range(through + 1)),
        "",
        "/-! Complete no-fault certificates use the source-order bit sequence",
        "of the official deterministic scalar. -/",
        "namespace Cryptopals.ConcreteFault66FullRunBridge",
        "open Cryptopals.ConcreteFault66Inference",
        "open Cryptopals.ConcreteFault66CurveProbe",
        "open Cryptopals.FaultOracle",
        "",
    ]
    for index in range(through + 1):
        tag = f"stage{index:02d}"
        module = f"Cryptopals.ConcreteFault66FullRunStage{index:02d}"
        lines += [
            f"theorem {tag}_bits_eq_secret :",
            f"    {module}.bits =",
            "      (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D) := by",
            "  decide",
            "",
            f"theorem {tag}_oracle_clear_secret :",
            f"    oracle fault {tag}_point {tag}_point",
            "      ((List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)) = true := by",
            f"  rw [← {tag}_bits_eq_secret]",
            f"  exact {module}.oracle_clear",
            "",
        ]
    lines += ["end Cryptopals.ConcreteFault66FullRunBridge", ""]
    return "\n".join(lines)


def render_audit(through: int) -> str:
    lines = ["import ConcreteFault66FullRunBridge", ""]
    for index in range(through + 1):
        tag = f"stage{index:02d}"
        prefix = "Cryptopals.ConcreteFault66FullRunBridge."
        lines.append(f"#print axioms {prefix}{tag}_bits_eq_secret")
        lines.append(f"#print axioms {prefix}{tag}_oracle_clear_secret")
    return "\n".join([*lines, ""])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", type=int, choices=range(30), default=1)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    source = render(args.through)
    audit = render_audit(args.through)
    if args.check:
        if TARGET.read_text(encoding="utf-8") != source:
            raise SystemExit("stale Challenge 66 full-run bridge")
        if AUDIT.read_text(encoding="utf-8") != audit:
            raise SystemExit("stale Challenge 66 full-run bridge audit")
        print(f"Challenge 66 bridge through stage {args.through} is current")
    else:
        TARGET.write_text(source, encoding="utf-8")
        AUDIT.write_text(audit, encoding="utf-8")
        print(TARGET)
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
        paths = sorted((lean_dir / ".lake/packages").glob("*/.lake/build/lib/lean"))
        paths.append(lean_dir / ".lake/build/lib/lean")
        env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
        compile_lean(TARGET, env, lean_binary)
        count = check_audit(AUDIT, compile_lean(AUDIT, env, lean_binary))
        added = register_sources({TARGET: source, AUDIT: audit})
        print(f"{count} axiom endpoints checked; {added} Lake targets registered")


if __name__ == "__main__":
    main()
