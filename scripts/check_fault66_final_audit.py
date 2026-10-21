"""Recheck the final Challenge 66 scan and integrated Set 8 axiom audits."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from check_fault66_full_runs import check_audit, compile_lean

LEAN = Path(__file__).resolve().parents[1] / "lean"


def main() -> None:
    env = os.environ.copy()
    user_elan = Path.home() / ".elan"
    if user_elan.is_dir():
        env["ELAN_HOME"] = str(user_elan)
    lean_binary = subprocess.run(
        ["elan", "which", "lean"], cwd=LEAN, env=env,
        capture_output=True, text=True, encoding="utf-8", check=True,
    ).stdout.strip()
    paths = sorted((LEAN / ".lake/packages").glob("*/.lake/build/lib/lean"))
    paths.append(LEAN / ".lake/build/lib/lean")
    env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
    compile_lean(LEAN / "Fault66IndexedScan.lean", env, lean_binary)
    for name in ("AuditFault66IndexedScan", "AuditSet8"):
        path = LEAN / f"{name}.lean"
        count = check_audit(path, compile_lean(path, env, lean_binary))
        print(f"{name}: {count} standard-axiom endpoints checked", flush=True)


if __name__ == "__main__":
    main()
