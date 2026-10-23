"""Refresh root Lean modules in dependency order with one compiler at a time.

Lake's per-target build can fan out over many stale imports. The default
strategy asks Lake for the first stale frontier, then permits a module build
only after a second no-build check reports that module alone. This avoids
thousands of separate probes of already-current imports. The older source
DFS remains available for diagnostics. Final Lake hashes are authoritative.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
ARTIFACTS = LEAN / ".lake" / "build" / "lib" / "lean"


def source_path(module: str) -> Path:
    return LEAN.joinpath(*module.split(".")).with_suffix(".lean")


def dependency_order(targets: list[str]) -> tuple[list[str], dict[str, list[str]]]:
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    needs = {entry["name"]: entry.get("needs", []) for entry in config["lean_lib"]}
    dependencies: dict[str, list[str]] = {}
    order: list[str] = []
    visiting: set[str] = set()

    def visit(module: str) -> None:
        if module in visiting:
            raise RuntimeError(f"Cyclic root build dependency: {module}")
        if module in dependencies or not source_path(module).is_file():
            return
        visiting.add(module)
        source = source_path(module).read_text(encoding="utf-8")
        imports = [
            name
            for line in re.findall(
                r"^(?:public )?import ([^\n]+)", source, re.MULTILINE
            )
            for name in line.split("--", 1)[0].split()
        ]
        deps = [
            name
            for name in dict.fromkeys(imports + needs.get(module, []))
            if source_path(name).is_file()
        ]
        for name in deps:
            visit(name)
        visiting.remove(module)
        dependencies[module] = deps
        order.append(module)

    for target in targets:
        if not source_path(target).is_file():
            raise ValueError(f"Expected a root Lean module: {target}")
        visit(target)
    return order, dependencies


def artifact(module: str, extension: str) -> Path:
    return ARTIFACTS.joinpath(*module.split(".")).with_suffix(extension)


def stale(module: str, dependencies: list[str]) -> bool:
    output = artifact(module, ".olean")
    if not output.is_file() or not artifact(module, ".trace").is_file():
        return True
    modified = output.stat().st_mtime_ns
    if source_path(module).stat().st_mtime_ns > modified:
        return True
    return any(
        not artifact(dep, ".olean").is_file()
        or artifact(dep, ".olean").stat().st_mtime_ns > modified
        for dep in dependencies
    )


def lake_path(override: str | None) -> str:
    if override:
        return override
    toolchain = (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip()
    directory = toolchain.replace("/", "--").replace(":", "---")
    executable = "lake.exe" if os.name == "nt" else "lake"
    path = Path.home() / ".elan" / "toolchains" / directory / "bin" / executable
    if not path.is_file():
        raise FileNotFoundError(f"Pinned Lake executable not found: {path}; use --lake")
    return str(path)


def invoke(
    lake: str, targets: list[str], *, check_only: bool = False
) -> subprocess.CompletedProcess[str]:
    command = [lake, "--log-level=error", "--quiet", "--fail-fast"]
    if configuration := os.environ.get("CRYPTOPALS_LEAN_CONFIG"):
        command.extend(["--file", configuration])
    if check_only:
        command.append("--no-build")
    return subprocess.run(
        [*command, "build", *targets],
        cwd=LEAN,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def build_module(lake: str, module: str) -> None:
    print(f"Building {module}", flush=True)
    result = invoke(lake, [module])
    if result.returncode:
        print((result.stdout + result.stderr)[-12000:], flush=True)
        raise RuntimeError(f"Serial Lean build failed: {module}")


def stale_frontier(
    result: subprocess.CompletedProcess[str], registered: set[str]
) -> list[str]:
    """Accept only Lake's explicit no-build stale-root failure summary."""
    if result.returncode == 0:
        return []
    output = result.stdout + result.stderr
    marker = "Some required targets logged failures:"
    if (
        "target is out-of-date and needs to be rebuilt" not in output
        or marker not in output
    ):
        raise RuntimeError("Lake cache probe failed:\n" + output[-8000:])
    summary = output.rsplit(marker, 1)[1]
    names = list(
        dict.fromkeys(re.findall(r"^- ([A-Za-z_]\w*(?:\.\w+)*)$", summary, re.M))
    )
    if not names or any(
        name not in registered or not source_path(name).is_file() for name in names
    ):
        raise RuntimeError("Unrecognized stale root frontier:\n" + summary[-4000:])
    return names


def build_frontiers(lake: str, targets: list[str], registered: set[str]) -> None:
    built = 0
    visiting: set[str] = set()

    def ensure_leaf(module: str) -> None:
        nonlocal built
        if module in visiting:
            raise RuntimeError(f"Cyclic stale frontier at {module}")
        visiting.add(module)
        try:
            while True:
                needed = stale_frontier(
                    invoke(lake, [module], check_only=True), registered
                )
                if not needed:
                    return
                if needed == [module]:
                    # All prerequisite hashes passed in this exact Lake probe.
                    # Only the requested root compiler work is stale.
                    build_module(lake, module)
                    built += 1
                    return
                prerequisites = [name for name in needed if name != module]
                if not prerequisites:
                    raise RuntimeError(f"Could not isolate a stale leaf for {module}")
                for dependency in prerequisites:
                    ensure_leaf(dependency)
        finally:
            visiting.remove(module)

    while True:
        needed = stale_frontier(invoke(lake, targets, check_only=True), registered)
        if not needed:
            print(
                f"PASS: {built} root libraries refreshed; "
                "aggregate Lake targets are current: " + ", ".join(targets),
                flush=True,
            )
            return
        print(f"Stale root frontier ({len(needed)}): " + ", ".join(needed), flush=True)
        for module in needed:
            ensure_leaf(module)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="+")
    parser.add_argument("--lake")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--strategy", choices=("frontier", "dfs"), default="frontier")
    options = parser.parse_args()
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    registered = {entry["name"] for entry in config["lean_lib"]}
    for target in options.targets:
        if target not in registered or not source_path(target).is_file():
            raise ValueError(f"Expected a registered root Lean module: {target}")
    lake = lake_path(options.lake)
    if options.strategy == "frontier" and not options.dry_run:
        build_frontiers(lake, options.targets, registered)
        return
    order, dependencies = dependency_order(options.targets)
    planned = [module for module in order if stale(module, dependencies[module])]
    print(
        f"Root dependency graph: {len(order)} modules; "
        f"{len(planned)} timestamp candidates",
        flush=True,
    )
    if options.dry_run:
        for module in planned:
            print(module)
        return
    missing = set(order) - registered
    if missing:
        raise RuntimeError("Unregistered root libraries: " + ", ".join(sorted(missing)))
    current: set[str] = set()
    next_report = 100

    def mark_current(module: str) -> None:
        if module in current:
            return
        # A successful Lake hash check already validates every prerequisite,
        # including `needs`. Reprobing those same imported libraries in a
        # later branch only repeats configuration/import hashing overhead.
        for dependency in dependencies[module]:
            mark_current(dependency)
        current.add(module)

    def ensure(module: str) -> None:
        nonlocal next_report
        if module in current:
            return
        if invoke(lake, [module], check_only=True).returncode == 0:
            mark_current(module)
            if len(current) >= next_report:
                print(
                    f"Validated {len(current)}/{len(order)} root prerequisites",
                    flush=True,
                )
                next_report = (len(current) // 100 + 1) * 100
            return
        # Every root prerequisite, including library `needs`, is hash-checked
        # before the module build is allowed to schedule any compiler work.
        for dependency in dependencies[module]:
            ensure(dependency)
        build_module(lake, module)
        mark_current(module)

    for target in options.targets:
        ensure(target)
    result = invoke(lake, options.targets, check_only=True)
    if result.returncode:
        print((result.stdout + result.stderr)[-12000:], flush=True)
        raise RuntimeError("Aggregate target still needs work after serial refresh")
    print(
        "PASS: aggregate Lake targets are current: " + ", ".join(options.targets),
        flush=True,
    )


if __name__ == "__main__":
    # A redirected Windows console may use a legacy code page. Preserve
    # compiler diagnostics instead of hiding them behind UnicodeEncodeError.
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.stderr.reconfigure(errors="backslashreplace")
    main()
