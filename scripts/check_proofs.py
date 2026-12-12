"""Build Lean models and reject proof dependencies beyond Lean's standard axioms."""

import re
import subprocess
import tomllib

from _common import ROOT, entrypoint, tool_environment
from check_proof_coverage import (
    EXCEPTION_MEMORY_MIB,
    LEAN_MEMORY_MIB,
    audit_batch,
    batches,
    build_batch_modules,
    build_module,
    inventory,
    lean_path,
    module_needs_build,
)

ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
DEPENDENCIES = re.compile(
    r"'([^']+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])"
)


def build_targets(*, env):
    """Build only stale targets in small groups, then ask Lake for completeness."""
    config = tomllib.loads((ROOT / "lean" / "lakefile.toml").read_text("utf-8"))
    targets = config.get("defaultTargets", [])
    if not targets or len(targets) != len(set(targets)):
        raise RuntimeError("Lean defaultTargets must be nonempty and unique")
    cached = subprocess.run(
        ["lake", "--no-build", "build"],
        cwd=ROOT / "lean",
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if cached.returncode == 0:
        print(f"Lean: {len(targets)} build targets checked (all current)")
        return
    build_batch_modules(targets, "default-targets", env)
    checked = subprocess.run(
        ["lake", "--no-build", "build"],
        cwd=ROOT / "lean",
        env=env,
        capture_output=True,
        text=True,
    )
    if checked.returncode:
        raise RuntimeError(
            "Lake still reports stale default targets after grouped builds:\n"
            f"{(checked.stdout + checked.stderr)[-3000:]}"
        )
    print(f"Lean: {len(targets)} build targets checked after grouped stale builds")


def query_axioms(path, env):
    """Keep normal audits small. Retry only a reported Lean memory failure."""
    for cap in (LEAN_MEMORY_MIB, EXCEPTION_MEMORY_MIB):
        result = subprocess.run(
            ["lean", "-M", str(cap), str(path)],
            cwd=ROOT / "lean",
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode == 0:
            return result.stdout
        if cap == LEAN_MEMORY_MIB and "excessive memory consumption" in result.stderr:
            print(
                f"{path.name} exhausted {cap} MiB, retrying at "
                f"{EXCEPTION_MEMORY_MIB} MiB",
                flush=True,
            )
            continue
        result.check_returncode()
    raise RuntimeError(f"No successful axiom report for {path.name}")


def audit(path, *, env):
    source = path.read_text(encoding="utf-8")
    for module in re.findall(r"^import ([\w.]+)$", source, re.MULTILINE):
        module_source = ROOT / "lean" / f"{module.replace('.', '/')}.lean"
        if module_source.is_file() and module_needs_build(module):
            build_module(module, env)
    expected = re.findall(r"^#print axioms (\S+)$", source, re.MULTILINE)
    lean_env = env.copy()
    lean_env["LEAN_PATH"] = lean_path()
    found = DEPENDENCIES.findall(query_axioms(path, lean_env))
    if not expected or [name for name, _ in found] != expected:
        raise RuntimeError(f"Missing or unexpected axiom audit output: {path.name}")
    for name, dependencies in found:
        axioms = {value.strip() for value in dependencies.split(",") if value.strip()}
        if unexpected := axioms - ALLOWED_AXIOMS:
            raise RuntimeError(
                f"{name} depends on unapproved axioms: {sorted(unexpected)}"
            )
    print(f"{path.name}: {len(found)} theorem dependencies checked")
    return len(found)


def main():
    declarations, static_names, duplicates = inventory()
    env = tool_environment()
    build_targets(env=env)
    audits = sorted((ROOT / "lean").glob("Audit*.lean"))
    if not audits:
        raise RuntimeError("No Lean proof audits found")
    count = sum(audit(path, env=env) for path in audits)
    generated = batches(declarations, static_names, 128)
    for index, batch in enumerate(generated):
        audit_batch(index, batch)
    print(
        f"Lean: {len(audits)} static audits ({count} checks, "
        f"{duplicates} redundant listings), {len(generated)} generated audits "
        f"({sum(map(len, generated))} checks); only standard foundational axioms."
    )


if __name__ == "__main__":
    entrypoint(main)
