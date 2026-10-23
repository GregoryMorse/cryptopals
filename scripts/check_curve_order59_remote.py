"""Prepare and verify an isolated Linux rebuild of the curve-order proofs.

Only the focused Lean dependency closure, pinned Lake configuration and
proof-check scripts enter the archive. Credentials and compiled artifacts
are never included. Upload the archive and this launcher separately; use
``launch ARCHIVE NEW_DIRECTORY`` on the already provisioned Linux host.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = "leanprover/lean4:v4.35.0-rc3"
JOBS = 32
# Linux's native import/interpreter working set differs from the local Windows
# toolchain: measured 2 GiB failures included one 3 GiB failure, passing at 4 GiB.
# This is an allocation ceiling on the large build host, not an RSS reservation.
COMPILER_MEMORY_MIB = 6144
UTC = timezone.utc  # noqa: UP017 -- the remote bootstrap also supports Python 3.9.
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
DEPENDENCIES = re.compile(
    r"'([^']+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])"
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def focused_configuration(source: str, modules: list[str], audits: list[str]) -> str:
    """Retain exact library blocks while avoiding an oversized Linux environment."""
    import tomllib  # Only preparation runs locally; bootstrap supports Python 3.9.

    config = tomllib.loads(source)
    entries = {entry["name"]: entry for entry in config["lean_lib"]}
    retained = {
        name for name, entry in entries.items()
        if any(module == name or module.startswith(name + ".") for module in modules)
        or "roots" in entry or "globs" in entry
    }
    while True:
        needed = {
            dependency for name in retained
            for dependency in entries[name].get("needs", [])
            if dependency in entries
        }
        if needed <= retained:
            break
        retained.update(needed)
    header, *blocks = re.split(r"(?m)^\[\[lean_lib\]\][ \t]*$", source)
    header = re.sub(
        r"^defaultTargets\s*=.*$", "defaultTargets = " + json.dumps(audits),
        header, flags=re.M,
    )
    chosen = []
    for block in blocks:
        entry = tomllib.loads("[[lean_lib]]" + block)["lean_lib"][0]
        if entry["name"] in retained:
            chosen.append("[[lean_lib]]" + block)
    result = header + "".join(chosen)
    focused = tomllib.loads(result)
    assert {entry["name"]: entry for entry in focused["lean_lib"]} == {
        name: entries[name] for name in retained
    }
    assert focused["defaultTargets"] == audits
    assert {key: value for key, value in focused.items()
            if key not in ("lean_lib", "defaultTargets")} == {
        key: value for key, value in config.items()
        if key not in ("lean_lib", "defaultTargets")
    }
    return result


def prepare() -> None:
    from build_lean_serial import dependency_order
    from check_schoof_source_proofs import AUDITS

    modules, _ = dependency_order(list(AUDITS))
    names = [f"lean/{name.replace('.', '/')}.lean" for name in modules]
    names += [
        "lean/AuditSet8.lean", "lean/lakefile.toml", "lean/lake-manifest.json",
        "lean/lean-toolchain", "scripts/_common.py", "scripts/check_proofs.py",
        "scripts/check_proof_coverage.py", "scripts/build_lean_serial.py",
        "scripts/check_schoof_source_proofs.py",
        "scripts/check_curve_order59_remote.py",
    ]
    files = {name: digest(ROOT / name) for name in sorted(set(names))}
    assert (ROOT / "lean/lean-toolchain").read_text().strip() == TOOLCHAIN
    expected, imports = [], []
    for name in AUDITS:
        source = (ROOT / "lean" / f"{name}.lean").read_text(encoding="utf-8")
        expected.extend(re.findall(r"^#print axioms (\S+)$", source, re.M))
        imports.extend(re.findall(r"^import (\S+)$", source, re.M))
    expected.extend(re.findall(
        r"^#print axioms (Cryptopals\.SchoofSplitTermination\.\S+)$",
        (ROOT / "lean/AuditSet8.lean").read_text(encoding="utf-8"), re.M,
    ))
    assert len(expected) == len(set(expected))
    snapshot = {
        "createdAtUtc": datetime.now(UTC).isoformat(), "toolchain": TOOLCHAIN,
        "modules": modules, "audits": list(AUDITS), "files": files,
        "expected": expected, "imports": list(dict.fromkeys(imports)),
    }
    folder = ROOT / "outputs/research" / datetime.now(UTC).strftime(
        "curve-order59-%Y%m%dT%H%M%SZ"
    )
    folder.mkdir(parents=True, exist_ok=False)
    focused = folder / "lakefile.order59.toml"
    focused.write_text(focused_configuration(
        (ROOT / "lean/lakefile.toml").read_text(encoding="utf-8"),
        modules, list(AUDITS),
    ), encoding="utf-8")
    combined = folder / "CurveOrder59CombinedAudit.lean"
    combined.write_text(
        "".join(f"import {name}\n" for name in snapshot["imports"])
        + "\n" + "".join(f"#print axioms {name}\n" for name in expected),
        encoding="utf-8",
    )
    snapshot["generatedFiles"] = {
        "lean/CurveOrder59CombinedAudit.lean": digest(combined),
        "lean/lakefile.order59.toml": digest(focused),
    }
    manifest = folder / "curve-order59-snapshot.json"
    manifest.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    archive = folder / "snapshot.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for name in files:
            path = ROOT / name
            assert path.resolve().is_relative_to(ROOT.resolve()), name
            bundle.add(path, arcname=name, recursive=False)
        bundle.add(combined, arcname="lean/CurveOrder59CombinedAudit.lean")
        bundle.add(focused, arcname="lean/lakefile.order59.toml")
        bundle.add(manifest, arcname=manifest.name)
    print(json.dumps({
        "archive": str(archive), "archiveSha256": digest(archive),
        "directory": folder.name, "files": len(files), "modules": len(modules),
    }))


def verify_snapshot(root: Path) -> dict:
    snapshot = json.loads((root / "curve-order59-snapshot.json").read_text())
    assert snapshot["toolchain"] == TOOLCHAIN
    for name, expected in {
        **snapshot["files"], **snapshot["generatedFiles"],
    }.items():
        path = root / name
        assert path.resolve().is_relative_to(root.resolve()), name
        if digest(path) != expected:
            raise RuntimeError(f"Source snapshot changed: {name}")
    return snapshot


def launch(archive_name: str, directory: str) -> None:
    if platform.system() != "Linux":
        raise RuntimeError("The isolated launcher requires Linux")
    if not directory.startswith(("curve-order59-", "run-")) or not all(
        char.isalnum() or char == "-" for char in directory
    ):
        raise ValueError("Expected a new curve-order59 directory name")
    parent = Path(archive_name).resolve().parent
    root = parent / directory
    assert root.resolve().parent == parent
    if root.exists():
        raise FileExistsError(f"Refusing to overwrite an existing run: {root}")
    if shutil.disk_usage(Path.home()).free < 10 * 2**30:
        raise RuntimeError("At least 10 GiB of free disk is required")
    root.mkdir()
    with tarfile.open(archive_name, "r:gz") as bundle:
        for member in bundle.getmembers():
            if not member.isfile():
                raise ValueError(f"Non-regular archive member: {member.name}")
            if not (root / member.name).resolve().is_relative_to(root.resolve()):
                raise ValueError(f"Unsafe archive member: {member.name}")
        # Validated regular files only, also on the server's Python 3.9.
        for member in bundle.getmembers():
            target = root / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.extractfile(member) as source:
                target.write_bytes(source.read())
    verify_snapshot(root)
    log = root / "build.log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            [
                sys.executable, "-u",
                str(root / "scripts/check_curve_order59_remote.py"), "run",
            ],
            cwd=root, stdout=output, stderr=subprocess.STDOUT, start_new_session=True,
        )
    (root / "build.pid").write_text(str(process.pid) + "\n")
    print(json.dumps({"root": str(root), "pid": process.pid, "log": str(log)}))


def compiler_environment(root: Path) -> tuple[dict, Path]:
    real = Path.home() / ".elan/toolchains" / TOOLCHAIN.replace("/", "--").replace(
        ":", "---"
    )
    if not (real / "bin/lean").is_file():
        raise FileNotFoundError(f"Install the pinned toolchain first: {real}")
    shadow = root / "compiler-toolchain"
    shadow.mkdir()
    for entry in real.iterdir():
        if entry.name != "bin":
            (shadow / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())
    (shadow / "bin").mkdir()
    for entry in (real / "bin").iterdir():
        if entry.name != "lean":
            (shadow / "bin" / entry.name).symlink_to(entry)
    slots = root / "compiler-slots"
    slots.mkdir()
    wrapper = shadow / "bin/lean"
    wrapper.write_text(
        "#!/usr/bin/env python3\n"
        "import fcntl, os, sys, time\n"
        f"real = {str(real / 'bin/lean')!r}\n"
        f"slots = {str(slots)!r}\n"
        f"jobs = {JOBS}\n"
        "if '-o' in sys.argv[1:]:\n"
        "    while True:\n"
        "        for index in range(jobs):\n"
        "            fd = os.open(os.path.join(slots, str(index)), "
        "os.O_CREAT | os.O_RDWR, 0o600)\n"
        "            try:\n"
        "                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "            except BlockingIOError:\n"
        "                os.close(fd)\n"
        "                continue\n"
        "            os.set_inheritable(fd, True)\n"
        "            os.execv(real, [real, *sys.argv[1:], "
        f"'-M', '{COMPILER_MEMORY_MIB}'])\n"
        "        time.sleep(0.1)\n"
        "os.execv(real, [real, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    environment = os.environ.copy()
    environment.update({
        "ELAN_TOOLCHAIN": TOOLCHAIN, "LEAN_SYSROOT": str(shadow),
        "LAKE_OVERRIDE_LEAN": "true", "LEAN_NUM_THREADS": "2",
        "LAKE_ARTIFACT_CACHE": "false", "LAKE_RESTORE_ARTIFACTS": "false",
        "LAKE_CACHE_DIR": "",
        "PATH": str(real / "bin") + os.pathsep + environment.get("PATH", ""),
    })
    return environment, real / "bin/lake"


def run() -> None:
    snapshot = verify_snapshot(ROOT)
    if (ROOT / "lean/.lake/build").exists():
        raise RuntimeError("A clean run must start without local build artifacts")
    environment, lake = compiler_environment(ROOT)
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": False,
        "toolchain": TOOLCHAIN, "platform": platform.platform(),
        "logicalCpus": os.cpu_count(), "compilerConcurrencyLimit": JOBS,
        "compilerAllocationCapMiB": COMPILER_MEMORY_MIB,
        "allocationPolicy": (
            "Remote Linux compiler invocations override configured allocation "
            "ceilings only; proof options and sources are unchanged. Two "
            "measured 2 GiB import/interpreter failures included a 3 GiB "
            "failure that passed at 4 GiB. The 6 GiB ceiling provides headroom "
            "on this large host; local Lake caps remain unchanged."
        ),
        "threadsPerCompiler": 2, "localDependencyModules": len(snapshot["modules"]),
        "sourceSnapshotSha256": digest(ROOT / "curve-order59-snapshot.json"),
        "originalConfigurationSha256": digest(ROOT / "lean/lakefile.toml"),
        "focusedConfigurationSha256": digest(ROOT / "lean/lakefile.order59.toml"),
        "configurationScope": (
            "Complete local dependency closure; retained library entries and "
            "needs unchanged. Unrelated library registrations and default "
            "targets are removed in a separate configuration file. The Linux "
            "worker overrides allocation ceilings as recorded separately."
        ),
        "sourceSha256": snapshot["files"], "stages": [],
        "scope": (
            "Clean isolated Linux Lake build of the complete focused local "
            "Schoof/SEA dependency closure and exact endpoint axiom audit; "
            "not the repository-wide generated audit"
        ),
    }
    destination = ROOT / "docs/benchmarks/curve-order59-clean-build.json"
    destination.parent.mkdir(parents=True)
    focused_lake = [str(lake), "--file", "lakefile.order59.toml"]
    commands = (
        ("pinnedMathlibCache", [*focused_lake, "exe", "cache", "get"]),
        ("cleanFocusedBuild", [
            *focused_lake, "--fail-fast", "build", *snapshot["audits"],
        ]),
        ("lakeFreshnessCheck", [
            *focused_lake, "--no-build", "--fail-fast", "build", *snapshot["audits"],
        ]),
    )
    for stage, command in commands:
        print(f"STAGE {stage}", flush=True)
        result = subprocess.run(command, cwd=ROOT / "lean", env=environment)
        report["stages"].append({"name": stage, "exitCode": result.returncode})
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if result.returncode:
            raise RuntimeError(f"Remote curve-order gate failed: {stage}")
    print("STAGE exactEndpointAudit", flush=True)
    environment["LEAN_PATH"] = os.pathsep.join([
        str(ROOT / "lean/.lake/build/lib/lean"),
        *(str(path) for path in sorted(
            (ROOT / "lean/.lake/packages").glob("*/.lake/build/lib/lean")
        )),
    ])
    result = subprocess.run(
        [str(lake.with_name("lean")), f"-M{COMPILER_MEMORY_MIB}",
         "CurveOrder59CombinedAudit.lean"],
        cwd=ROOT / "lean", env=environment, capture_output=True,
        text=True, encoding="utf-8",
    )
    (ROOT / "endpoint-audit.log").write_text(
        result.stdout + result.stderr, encoding="utf-8",
    )
    report["stages"].append({
        "name": "exactEndpointAudit", "exitCode": result.returncode,
    })
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if result.returncode:
        raise RuntimeError("Exact endpoint audit failed; see endpoint-audit.log")
    found = DEPENDENCIES.findall(result.stdout)
    if [name for name, _ in found] != snapshot["expected"]:
        raise RuntimeError("Missing or unexpected exact axiom audit output")
    for name, dependencies in found:
        used = {value.strip() for value in dependencies.split(",") if value.strip()}
        if used - ALLOWED_AXIOMS:
            raise RuntimeError(f"Unexpected axioms for {name}: {sorted(used)}")
    verify_snapshot(ROOT)
    missing = [name for name in snapshot["modules"] if not (
        ROOT / "lean/.lake/build/lib/lean" / f"{name.replace('.', '/')}.olean"
    ).is_file()]
    if missing:
        raise RuntimeError(f"Missing focused artifacts: {missing}")
    audit = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "toolchain": TOOLCHAIN,
        "passed": True, "theorems": len(found), "lakeFreshnessChecked": True,
        "memoryCapMiB": COMPILER_MEMORY_MIB,
        "allowedAxioms": sorted(ALLOWED_AXIOMS),
        "allocationPolicy": report["allocationPolicy"],
        "auditFiles": [f"{name}.lean" for name in snapshot["audits"]],
        "additionalNamespace": "Cryptopals.SchoofSplitTermination",
        "auditSourceSha256": {
            f"lean/{name}.lean": snapshot["files"][f"lean/{name}.lean"]
            for name in snapshot["audits"]
        },
        "directImportSourceSha256": {
            f"lean/{name.replace('.', '/')}.lean": snapshot["files"][
                f"lean/{name.replace('.', '/')}.lean"
            ] for name in snapshot["imports"]
            if f"lean/{name.replace('.', '/')}.lean" in snapshot["files"]
        },
        "sourceSnapshotSha256": report["sourceSnapshotSha256"],
        "executionPlatform": report["platform"], "scope": report["scope"],
        "focusedConfigurationSha256": report["focusedConfigurationSha256"],
        "originalConfigurationSha256": report["originalConfigurationSha256"],
        "configurationScope": report["configurationScope"],
    }
    (ROOT / "docs/benchmarks/schoof-source-audit.json").write_text(
        json.dumps(audit, indent=2) + "\n", encoding="utf-8",
    )
    report.update(passed=True, theorems=len(found), completedAtUtc=datetime.now(
        UTC
    ).isoformat())
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"PASS clean build and {audit['theorems']} exact axiom endpoints", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    launcher = commands.add_parser("launch")
    launcher.add_argument("archive")
    launcher.add_argument("directory")
    commands.add_parser("run")
    options = parser.parse_args()
    if options.command == "prepare":
        prepare()
    elif options.command == "launch":
        launch(options.archive, options.directory)
    else:
        run()


if __name__ == "__main__":
    main()
