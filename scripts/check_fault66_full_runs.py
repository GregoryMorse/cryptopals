"""Generate and kernel-check bounded Challenge 66 full-run certificates.

Each Lean invocation has its own 2048 MiB budget. Curve-to-wire checks are
split into four-operation modules after stage zero, so the later long scalar
multiplications do not accumulate interpreter state in one process.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import tomllib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from generate_fault66_full_run import (
    audit_path_for,
    hash_path_for,
    path_for,
    render,
)

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
MEMORY_MIB = 2048
AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
DEPENDENCIES = re.compile(
    r"'([^']+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])"
)


def source_map(stage: int) -> dict[Path, str]:
    chunk_size = 0 if stage == 0 else 4
    hash_source, source, audit_source, chunks = render(stage, 31, chunk_size)
    return {
        hash_path_for(stage): hash_source,
        **chunks,
        path_for(stage): source,
        audit_path_for(stage): audit_source,
    }


def compile_lean(path: Path, env: dict[str, str], lean_binary: str) -> str:
    output = LEAN / ".lake/build/lib/lean" / f"{path.stem}.olean"
    result = subprocess.run(
        [lean_binary, "-M", str(MEMORY_MIB), path.name,
         "-o", str(output)],
        cwd=LEAN,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode:
        raise RuntimeError(f"{path.name} failed:\n{result.stdout}{result.stderr}")
    return result.stdout


def check_audit(path: Path, output: str) -> int:
    expected = re.findall(r"^#print axioms (\S+)$",
                          path.read_text(encoding="utf-8"), re.MULTILINE)
    found = DEPENDENCIES.findall(output)
    if [name for name, _ in found] != expected:
        raise RuntimeError(f"incomplete axiom audit: {path.name}")
    for name, dependencies in found:
        actual = {item.strip() for item in dependencies.split(",") if item.strip()}
        if unknown := actual - AXIOMS:
            raise RuntimeError(f"{name} has unexpected axioms: {sorted(unknown)}")
    return len(found)


def register_sources(sources: dict[Path, str]) -> int:
    lakefile = LEAN / "lakefile.toml"
    config = tomllib.loads(lakefile.read_text(encoding="utf-8"))
    existing = {entry["name"] for entry in config.get("lean_lib", [])}
    missing = [path.stem for path in sources if path.stem not in existing]
    if missing:
        additions = "".join(f"\n[[lean_lib]]\nname = \"{name}\"\n"
                            for name in missing)
        with lakefile.open("ab") as handle:
            handle.write(additions.encode("utf-8"))
    return len(missing)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, choices=range(30), default=0)
    parser.add_argument("--through", type=int, choices=range(30), default=1)
    parser.add_argument("--write", action="store_true",
                        help="regenerate certificates before checking")
    parser.add_argument("--source-only", action="store_true",
                        help="check generated sources without invoking Lean")
    parser.add_argument("--audit-only", action="store_true",
                        help="audit already-built certificate modules")
    parser.add_argument("--workers", type=int, default=1,
                        help="parallel independent curve chunks per stage")
    args = parser.parse_args()
    if args.start > args.through:
        parser.error("--start must not exceed --through")
    if args.source_only and args.audit_only:
        parser.error("--source-only and --audit-only are mutually exclusive")
    if not 1 <= args.workers <= 4:
        parser.error("--workers must be between 1 and 4")
    env = os.environ.copy()
    user_elan = Path.home() / ".elan"
    if user_elan.is_dir():
        env["ELAN_HOME"] = str(user_elan)
    lean_binary = ""
    if not args.source_only:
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
                raise RuntimeError(f"stale or missing generated certificate: {path}")
        print(f"stage {stage:02d}: {len(sources)} source files current", flush=True)
        if args.source_only:
            continue
        audit_output = ""
        if args.workers > 1 and not args.audit_only:
            hash_path = hash_path_for(stage)
            compile_lean(hash_path, env, lean_binary)
            print(f"  {hash_path.name}: kernel checked", flush=True)
            chunks = [path for path in sources if "Chunk" in path.stem]
            with ThreadPoolExecutor(max_workers=args.workers) as pool:
                futures = {pool.submit(compile_lean, path, env, lean_binary): path
                           for path in chunks}
                for future in as_completed(futures):
                    future.result()
                    print(f"  {futures[future].name}: kernel checked", flush=True)
            for path in (path_for(stage), audit_path_for(stage)):
                output = compile_lean(path, env, lean_binary)
                print(f"  {path.name}: kernel checked", flush=True)
                if path == audit_path_for(stage):
                    audit_output = output
        else:
            for path in sources:
                if args.audit_only and path != audit_path_for(stage):
                    continue
                output = compile_lean(path, env, lean_binary)
                print(f"  {path.name}: kernel checked", flush=True)
                if path == audit_path_for(stage):
                    audit_output = output
        count = check_audit(audit_path_for(stage), audit_output)
        print(f"stage {stage:02d}: {count} axiom endpoints passed", flush=True)
        if not args.audit_only:
            added = register_sources(sources)
            print(f"stage {stage:02d}: {added} Lake targets registered", flush=True)


if __name__ == "__main__":
    main()
