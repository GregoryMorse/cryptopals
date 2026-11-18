"""Replay the source-pinned F07 mathematics audits with the installed Lean toolchain."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from _common import ROOT, entrypoint
from build_lean_serial import LEAN, lake_path
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, without_comments


PLAN = ROOT / "docs/benchmarks/mathematics-finish-rounds.json"
TOOLCHAIN = "leanprover/lean4:v4.35.0-rc3"
IMPORTS = re.compile(r"^(?:public )?import[ \t]+([^\n]+)$", re.MULTILINE)
MODULE = re.compile(r"[A-Za-z_]\w*(?:\.\w+)*")
MEMORY_MIB = 2048


def digest(path: Path, *, normalize_lines: bool = False) -> str:
    data = path.read_bytes()
    if normalize_lines:
        data = data.replace(b"\r\n", b"\n")
    return sha256(data).hexdigest()


def merge_pins(destination: dict, pins: dict) -> None:
    for name, expected in pins.items():
        if name in destination and destination[name] != expected:
            raise ValueError(f"Receipts disagree about {name}")
        destination[name] = expected


def read_receipts(scope: str, plan: dict) -> dict:
    round_row = next(row for row in plan["rounds"] if row["id"] == "F07")
    result = {}
    for relative in round_row["inputEvidence"]:
        if not relative.startswith("docs/benchmarks/") or not relative.endswith("-proofs.json"):
            continue
        path = (ROOT / relative).resolve()
        if not path.is_relative_to(PLAN.parent):
            raise ValueError(f"Receipt outside the benchmark directory: {relative}")
        data = path.read_bytes()
        if plan["reusedEvidenceSha256"].get(relative) != sha256(data).hexdigest():
            raise ValueError(f"Receipt hash changed: {relative}")
        receipt = json.loads(data)
        if not receipt.get("pureMathematicsOnly") or "sourceSha256Lf" not in receipt:
            continue
        fixed_width = path.name.startswith("fixed-width-")
        if scope == "all" or (scope == "fixed-width") == fixed_width:
            if receipt.get("passed") is not True or receipt["toolchain"] != TOOLCHAIN:
                raise ValueError(f"Unexpected proof receipt status or toolchain: {relative}")
            result[relative] = receipt
    if not result:
        raise ValueError(f"No F07 receipts for {scope}")
    return result


def ordered_sources(sources: dict[str, Path], cached_modules: set[str]) -> tuple[list[str], set[str]]:
    order: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()
    used_cache: set[str] = set()

    def visit(module: str) -> None:
        if module in visited:
            return
        if module in visiting:
            raise ValueError(f"Cyclic Lean imports at {module}")
        visiting.add(module)
        source = without_comments(sources[module].read_text(encoding="utf-8"))
        for line in IMPORTS.findall(source):
            for dependency in line.split():
                if not MODULE.fullmatch(dependency):
                    raise ValueError(f"Unexpected import in {module}: {dependency}")
                if dependency in sources:
                    visit(dependency)
                elif dependency in cached_modules:
                    used_cache.add(dependency)
                elif LEAN.joinpath(*dependency.split(".")).with_suffix(".lean").is_file():
                    raise ValueError(f"Unpinned project import {dependency} in {module}")
        visiting.remove(module)
        visited.add(module)
        order.append(module)

    for module in sources:
        visit(module)
    return order, used_cache


def compile_sources(
    compiler: Path, order: list[str], sources: dict[str, Path], package_paths: list[Path],
    project_cache: Path | None,
) -> dict[str, list[str]]:
    audited: dict[str, list[str]] = {}
    with TemporaryDirectory(prefix="cryptopals-f07-") as temporary:
        work = Path(temporary)
        paths = [work, *package_paths]
        if project_cache is not None:
            paths.append(project_cache)
        environment = dict(os.environ, LEAN_PATH=os.pathsep.join(map(str, paths)), LEAN_NUM_THREADS="1")
        for module in order:
            source = sources[module]
            output = work.joinpath(*module.split(".")).with_suffix(".olean")
            output.parent.mkdir(parents=True, exist_ok=True)
            print(f"Checking {module}", file=sys.stderr, flush=True)
            result = subprocess.run(
                [compiler, "-M", str(MEMORY_MIB), f"--root={LEAN}", "-o", output, source],
                cwd=LEAN, env=environment, capture_output=True, text=True, encoding="utf-8",
            )
            reports = DEPENDENCIES.findall(result.stdout)
            if result.returncode or result.stderr.strip() or DEPENDENCIES.sub("", result.stdout).strip():
                raise RuntimeError(f"Lean check failed for {module}\n{result.stdout}{result.stderr}")
            expected = PRINT.findall(source.read_text(encoding="utf-8"))
            if [name for name, _ in reports] != expected:
                raise ValueError(f"Lean reported different audit names in {module}")
            for name, dependencies in reports:
                axioms = sorted(part.strip() for part in dependencies.split(",") if part.strip())
                if not set(axioms) <= ALLOWED_AXIOMS:
                    raise ValueError(f"Unexpected Lean axioms in {name}: {axioms}")
                merge_pins(audited, {name: axioms})
    return audited


def replay(scope: str, compiler: Path) -> dict:
    plan_bytes = PLAN.read_bytes()
    receipts = read_receipts(scope, json.loads(plan_bytes))
    protected = json.loads((ROOT / "outputs/research/mathematics/controller-wip.json").read_bytes())[
        "protectedSourceSha256"
    ]
    source_pins: dict[str, str] = {}
    cache_pins: dict[str, str] = {}
    expected_axioms: dict[str, list[str]] = {}
    sources: dict[str, Path] = {}
    for relative, receipt in receipts.items():
        pins = receipt["sourceSha256Lf"]
        merge_pins(source_pins, pins)
        merge_pins(cache_pins, receipt.get("cachedOleanSha256", {}))
        names = receipt["theoremNames"]
        if len(set(names)) != len(names) or len(names) != receipt["checkedExactNames"]:
            raise ValueError(f"Invalid theorem count in {relative}")
        dependencies = {name: sorted(axioms) for name, axioms in receipt["axiomDependencies"].items()}
        if set(names) != set(dependencies):
            raise ValueError(f"Invalid theorem dependency table in {relative}")
        merge_pins(expected_axioms, dependencies)
    for relative, expected in source_pins.items():
        path = (ROOT / relative).resolve()
        if not path.is_relative_to(LEAN) or path.suffix != ".lean":
            raise ValueError(f"Invalid Lean source pin: {relative}")
        canonical = path.relative_to(ROOT).as_posix()
        if relative != canonical or relative in protected or not MODULE.fullmatch(
            module := ".".join(path.relative_to(LEAN).with_suffix("").parts)
        ):
            raise ValueError(f"Unexpected Lean source: {relative}")
        if digest(path, normalize_lines=True) != expected:
            raise ValueError(f"Lean source hash changed: {relative}")
        sources[module] = path
    project_cache = LEAN / ".lake/build/lib/lean"
    cache = {}
    for relative, expected in cache_pins.items():
        path = (ROOT / relative).resolve()
        if not path.is_relative_to(project_cache) or path.suffix != ".olean":
            raise ValueError(f"Unexpected Lean artifact pin: {relative}")
        cache[".".join(path.relative_to(project_cache).with_suffix("").parts)] = (path, expected)
    order, used_cache = ordered_sources(sources, set(cache))
    for module in used_cache:
        path, expected = cache[module]
        if digest(path) != expected:
            raise ValueError(f"Cached project import hash changed: {module}")
    package_root = LEAN / ".lake/packages"
    package_paths = sorted(path / ".lake/build/lib/lean" for path in package_root.iterdir() if path.is_dir())
    if not (package_root / "mathlib/.lake/build/lib/lean/Mathlib").is_dir():
        raise FileNotFoundError("Compiled Mathlib is required in lean/.lake/packages/mathlib")
    audited = compile_sources(compiler, order, sources, package_paths, project_cache if used_cache else None)
    if audited != expected_axioms:
        raise ValueError("Lean's exact theorem or axiom reports differ from the receipts")
    for relative, expected in source_pins.items():
        if digest(ROOT / relative, normalize_lines=True) != expected:
            raise ValueError(f"Lean source changed during replay: {relative}")
    for module in used_cache:
        path, expected = cache[module]
        if digest(path) != expected:
            raise ValueError(f"Cached project import changed during replay: {module}")
    if PLAN.read_bytes() != plan_bytes:
        raise ValueError("The F07 plan changed during replay")
    return dict(
        passed=True, scope=scope, receipts=len(receipts), sourceModules=len(order),
        checkedExactNames=len(audited), leanMemoryMiB=MEMORY_MIB, cachedProjectImports=sorted(used_cache),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("all", "finite", "fixed-width"), default="all")
    parser.add_argument("--lean", type=Path, help="Path to an installed Lean 4.35.0-rc3 executable")
    arguments = parser.parse_args()
    executable = "lean.exe" if os.name == "nt" else "lean"
    compiler = arguments.lean or Path(lake_path(None)).with_name(executable)
    compiler = compiler.resolve(strict=True)
    if (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip() != TOOLCHAIN:
        raise ValueError(f"This replay expects {TOOLCHAIN}")
    version = subprocess.check_output([compiler, "--version"], cwd=LEAN, encoding="utf-8")
    if not version.startswith("Lean (version 4.35.0-rc3,"):
        raise ValueError(f"This replay requires Lean 4.35.0-rc3, got {version.strip()}")
    print(json.dumps(replay(arguments.scope, compiler)))


if __name__ == "__main__":
    entrypoint(main)
