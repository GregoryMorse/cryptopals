"""Audit every public Lean theorem missed by the checked static audit files.

The generated batches are deliberately small: each imports its declaring
modules and asks Lean itself for the theorem's transitive axiom dependencies.
The scanner only chooses names; Lean decides whether they exist and are sound.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import tomllib
from dataclasses import dataclass
from functools import cache

from _common import ROOT, entrypoint, tool_environment

ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
DEPENDENCIES = re.compile(
    r"'(\S+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])"
)
PRINT = re.compile(r"^#print axioms (\S+)$", re.MULTILINE)
THEOREM = re.compile(
    r"^(?:@\[[^\n]*\][ \t]*)?"
    r"(?:(?:public|protected)[ \t]+)?(?:theorem|lemma)[ \t]+([\w.']+)",
    re.MULTILINE,
)
NAMESPACE = re.compile(r"^namespace (\S+)", re.MULTILINE)
IMPORT = re.compile(
    r"^[ \t]*(?:(?:public|meta)[ \t]+)*import[ \t]+(?:all[ \t]+)?([\w.']+)",
    re.MULTILINE,
)
UNPROVED = re.compile(r"\b(?:sorry|admit|axiom)\b")
DEFAULT_BATCH_SIZE = 128
LEAN_MEMORY_MIB = 2048
EXCEPTION_MEMORY_MIB = 4096


@dataclass(frozen=True)
class Declaration:
    module: str
    qualified_name: str


def without_comments(source: str, *, mask_strings: bool = True) -> str:
    """Mask Lean's nested comments and optionally strings, preserving line starts."""
    output: list[str] = []
    index = 0
    depth = 0
    quoted = False
    while index < len(source):
        pair = source[index : index + 2]
        char = source[index]
        if depth:
            if pair == "/-":
                depth += 1
                output.extend("  ")
                index += 2
                continue
            if pair == "-/":
                depth -= 1
                output.extend("  ")
                index += 2
                continue
            output.append("\n" if char == "\n" else " ")
        elif quoted:
            if char == "\\" and index + 1 < len(source):
                output.extend("  " if mask_strings else source[index : index + 2])
                index += 2
                continue
            if char == '"':
                quoted = False
            output.append(" " if mask_strings and char != "\n" else char)
        elif pair == "/-":
            depth = 1
            output.extend("  ")
            index += 2
            continue
        elif pair == "--":
            while index < len(source) and source[index] != "\n":
                output.append(" ")
                index += 1
            continue
        elif char == '"':
            quoted = True
            output.append(" " if mask_strings else char)
        else:
            output.append(char)
        index += 1
    if depth or quoted:
        raise RuntimeError("Unclosed Lean comment or string in proof inventory")
    return "".join(output)


def reject_unproved_markers(path: os.PathLike[str], code: str) -> None:
    if match := UNPROVED.search(code):
        line = code.count("\n", 0, match.start()) + 1
        raise RuntimeError(f"Unproved Lean marker {match.group()}: {path}:{line}")


def model_namespace(source: str, filename: str) -> str:
    """Permit reopening one model namespace, including after a section ends."""
    namespaces = NAMESPACE.findall(source)
    if len(namespaces) == 1:
        return namespaces[0]
    if len(set(namespaces)) == 1:
        name = namespaces[0]
        boundary = re.compile(
            rf"^(namespace|end)[ \t]+{re.escape(name)}[ \t]*$", re.MULTILINE
        )
        events = [(item.start(), item[1]) for item in boundary.finditer(source)]
        events.extend(
            (item.start(), "declaration") for item in THEOREM.finditer(source)
        )
        inside = False
        opened = 0
        for _, event in sorted(events):
            if event == "namespace" and not inside:
                opened += 1
                inside = True
            elif event == "end" and inside:
                inside = False
            elif event != "declaration" or not inside:
                break
        else:
            if not inside and opened == len(namespaces):
                return name
    raise RuntimeError(f"Expected one model namespace: {filename}")


def inventory() -> tuple[list[Declaration], set[str], int]:
    lean_dir = ROOT / "lean"
    declarations: list[Declaration] = []
    for path in sorted(lean_dir.glob("*.lean")):
        source = without_comments(path.read_text(encoding="utf-8"))
        reject_unproved_markers(path, source)
        names = THEOREM.findall(source)
        if not names:
            continue
        namespace = model_namespace(source, path.name)
        declarations.extend(
            Declaration(path.stem, f"{namespace}.{name}") for name in names
        )
    for path in sorted((lean_dir / "TauCeti").rglob("*.lean")):
        source = without_comments(path.read_text(encoding="utf-8"))
        reject_unproved_markers(path, source)
    qualified = [item.qualified_name for item in declarations]
    if len(qualified) != len(set(qualified)):
        raise RuntimeError("A public theorem is declared in more than one file")
    configuration = tomllib.loads(
        (lean_dir / "lakefile.toml").read_text(encoding="utf-8")
    )
    registered = {target["name"] for target in configuration.get("lean_lib", [])}
    required_targets = {
        path.stem
        for path in lean_dir.glob("*.lean")
        if not path.stem.startswith("Audit")
    } | {item.module for item in declarations}
    if missing_targets := sorted(required_targets - registered):
        raise RuntimeError(
            f"Lean source modules absent from lakefile.toml: {missing_targets}"
        )

    static = [
        name
        for path in sorted(lean_dir.glob("Audit*.lean"))
        for name in PRINT.findall(path.read_text(encoding="utf-8"))
    ]
    return declarations, set(static), len(static) - len(set(static))


def batches(
    declarations: list[Declaration], static_names: set[str], batch_size: int
) -> list[list[Declaration]]:
    if batch_size < 1:
        raise ValueError("The batch size must be positive")
    missing = [item for item in declarations if item.qualified_name not in static_names]
    result: list[list[Declaration]] = []
    current: list[Declaration] = []
    for item in missing:
        if current and len(current) >= batch_size and item.module != current[-1].module:
            result.append(current)
            current = []
        current.append(item)
    if current:
        result.append(current)
    return result


def lean_path() -> str:
    lean_dir = ROOT / "lean"
    paths = [lean_dir / ".lake/build/lib/lean"]
    paths.extend(sorted((lean_dir / ".lake/packages").glob("*/.lake/build/lib/lean")))
    return os.pathsep.join(str(path.resolve()) for path in paths)


@cache
def module_needs_build(module: str) -> bool:
    source = ROOT / "lean" / f"{module.replace('.', '/')}.lean"
    object_file = (
        ROOT / "lean/.lake/build/lib/lean" / f"{module.replace('.', '/')}.olean"
    )
    if not source.is_file():
        return False
    if not object_file.is_file():
        return True
    compiled_at = object_file.stat().st_mtime_ns
    if source.stat().st_mtime_ns > compiled_at:
        return True
    code = without_comments(source.read_text(encoding="utf-8"))
    for dependency in IMPORT.findall(code):
        dependency_source = ROOT / "lean" / f"{dependency.replace('.', '/')}.lean"
        if not dependency_source.is_file():
            continue
        dependency_object = (
            ROOT / "lean/.lake/build/lib/lean" / f"{dependency.replace('.', '/')}.olean"
        )
        if (
            module_needs_build(dependency)
            or dependency_object.stat().st_mtime_ns > compiled_at
        ):
            return True
    return False


def build_module(module: str, environment: dict[str, str]) -> None:
    build_batch_modules([module], module.replace(".", "_"), environment)


def build_batch_modules(
    modules: list[str], label: str, environment: dict[str, str]
) -> None:
    """Ask Lake for minimal stale leaves, then build those leaves sequentially."""
    if not modules:
        return
    directory = ROOT / "outputs/proof-coverage"
    directory.mkdir(parents=True, exist_ok=True)
    for round_index in range(1000):
        check_log = directory / f"check-audit-{label}-{round_index:04d}.log"
        with check_log.open("w", encoding="utf-8") as stream:
            checked = subprocess.run(
                ["lake", "--no-build", "build", *modules],
                cwd=ROOT / "lean",
                env=environment,
                stdout=stream,
                stderr=subprocess.STDOUT,
            )
        if checked.returncode == 0:
            module_needs_build.cache_clear()
            return
        report = check_log.read_text(encoding="utf-8", errors="replace")
        stale = list(dict.fromkeys(re.findall(r"^- ([\w.]+)$", report, re.MULTILINE)))
        if not stale or any(
            not (ROOT / "lean" / f"{module.replace('.', '/')}.lean").is_file()
            for module in stale
        ):
            raise RuntimeError(
                f"Lake could not identify local stale modules for audit {label}; "
                f"see {check_log}:\n{report[-2500:]}"
            )
        print(
            f"Building {len(stale)} stale Lean dependencies for audit {label} "
            f"(round {round_index + 1})",
            flush=True,
        )
        for index, module in enumerate(stale):
            print(f"  {index + 1}/{len(stale)}: {module}", flush=True)
            log = directory / f"build-audit-{label}-{round_index:04d}-{index:04d}.log"
            with log.open("w", encoding="utf-8") as stream:
                result = subprocess.run(
                    ["lake", "build", module],
                    cwd=ROOT / "lean",
                    env=environment,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                )
            if result.returncode:
                raise RuntimeError(
                    f"Lake failed to build {module} for audit {label}; see {log}:\n"
                    f"{log.read_text(encoding='utf-8', errors='replace')[-2500:]}"
                )
            module_needs_build.cache_clear()
    raise RuntimeError(f"Audit {label} exceeded 1000 Lake freshness rounds")


def audit_batch(
    index: int | str,
    declarations: list[Declaration],
    *,
    memory_mib: int = LEAN_MEMORY_MIB,
) -> None:
    label = str(index).zfill(4)
    target = ROOT / "outputs/proof-coverage" / f"GeneratedAudit{label}.lean"
    target.parent.mkdir(parents=True, exist_ok=True)
    modules = dict.fromkeys(item.module for item in declarations)
    environment = tool_environment()
    build_batch_modules(list(modules), label, environment)
    target.write_text(
        "\n".join(
            [
                *(f"import {module}" for module in modules),
                "",
                *(f"#print axioms {item.qualified_name}" for item in declarations),
                "",
            ]
        ),
        encoding="utf-8",
    )
    environment["LEAN_PATH"] = lean_path()
    for _ in range(32):
        result = subprocess.run(
            ["lean", "-M", str(memory_mib), str(target)],
            cwd=ROOT / "lean",
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        missing = re.search(r"unknown module prefix '([\w.]+)'", result.stdout)
        if missing:
            module = missing.group(1)
            source = ROOT / "lean" / f"{module.replace('.', '/')}.lean"
            if source.is_file() and module_needs_build(module):
                build_module(module, environment)
                continue
        break
    else:
        raise RuntimeError(f"Too many missing dependencies in generated audit {index}")
    if result.returncode:
        errors = [
            line
            for line in result.stdout.splitlines()
            if "error:" in line or "error(" in line
        ]
        if (
            len(declarations) == 1
            and memory_mib == LEAN_MEMORY_MIB
            and "excessive memory consumption" in result.stderr
        ):
            print(
                f"Generated audit {index}: one theorem needs a "
                f"{EXCEPTION_MEMORY_MIB} MiB axiom-query exception",
                flush=True,
            )
            audit_batch(
                index,
                declarations,
                memory_mib=EXCEPTION_MEMORY_MIB,
            )
            return
        if not errors and len(declarations) > 1:
            midpoint = len(declarations) // 2
            print(
                f"Generated audit {index}: splitting {len(declarations)} "
                "theorems after a Lean process failure",
                flush=True,
            )
            audit_batch(f"{index}a", declarations[:midpoint], memory_mib=memory_mib)
            audit_batch(f"{index}b", declarations[midpoint:], memory_mib=memory_mib)
            return
        raise RuntimeError(
            f"Generated audit {index} failed with exit {result.returncode} "
            f"(source: {target}):\n"
            f"{chr(10).join(errors[:12])}\n"
            f"stdout head: {result.stdout[:800]}\n"
            f"stdout tail: {result.stdout[-800:]}\n"
            f"stderr tail: {result.stderr[-1500:]}"
        )
    found = DEPENDENCIES.findall(result.stdout)
    expected = [item.qualified_name for item in declarations]
    if [name for name, _ in found] != expected:
        raise RuntimeError(
            f"Generated audit {index} returned {len(found)} of "
            f"{len(expected)} theorem results: {result.stdout[-3000:]}"
        )
    for name, dependencies in found:
        actual = {part.strip() for part in dependencies.split(",") if part.strip()}
        if unexpected := actual - ALLOWED_AXIOMS:
            raise RuntimeError(f"{name} uses unapproved axioms: {sorted(unexpected)}")
    print(
        f"Generated audit {index}: {len(found)} theorem dependencies checked "
        f"at {memory_mib} MiB"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--batch", type=int)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--end", type=int)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    options = parser.parse_args()

    declarations, static_names, duplicates = inventory()
    work = batches(declarations, static_names, options.batch_size)
    missing = sum(map(len, work))
    print(
        f"Lean coverage: {len(declarations)} declared public theorems; "
        f"{len(declarations) - missing} statically listed; "
        f"{missing} require {len(work)} generated batches; "
        f"{duplicates} redundant static listings"
    )
    if options.report:
        return
    if options.batch is not None:
        if not 0 <= options.batch < len(work):
            raise ValueError(f"Batch must be between 0 and {len(work) - 1}")
        audit_batch(options.batch, work[options.batch])
        return
    end = len(work) if options.end is None else options.end
    if not 0 <= options.start <= end <= len(work):
        raise ValueError(f"Expected 0 <= start <= end <= {len(work)}")
    for index in range(options.start, end):
        audit_batch(index, work[index])


if __name__ == "__main__":
    entrypoint(main)
