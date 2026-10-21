"""Kernel-check source-shaped Challenge 66 classifier receipts by stage."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_fault66_full_runs import check_audit, compile_lean, register_sources
from generate_fault66_classifier_bridge import ROOT, render

LEAN = ROOT / "lean"


def source_map(stage: int) -> dict[Path, str]:
    name = f"ConcreteFault66ClassifierStage{stage:02d}"
    source, audit = render(stage, stage, f"Cryptopals.{name}")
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
                        help="register previously checked receipts")
    args = parser.parse_args()
    if args.start > args.through:
        parser.error("--start must not exceed --through")
    if args.register_only and (args.write or args.no_register):
        parser.error("--register-only requires existing sources and registration")
    env = os.environ.copy()
    user_elan = Path.home() / ".elan"
    if user_elan.is_dir():
        env["ELAN_HOME"] = str(user_elan)
    resolution = subprocess.run(
        ["elan", "which", "lean"], cwd=LEAN, env=env,
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    lean_binary = resolution.stdout.strip()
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
                raise RuntimeError(f"stale or missing classifier: {path}")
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
            f"stage {stage:02d}: classifier and {count} axiom endpoint"
            f" checked; {added} Lake targets registered", flush=True,
        )


if __name__ == "__main__":
    main()
