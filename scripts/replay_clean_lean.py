"""Resume a fresh project-source build without importing the project's Lake cache.

The complete schedule contains every tracked module and the generated axiom jobs.
An intermediate set checkpoint certifies only the actual dependency closure and
printed names at that point. All checkpoints are specific to their exact inputs.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from hashlib import file_digest, sha256
from pathlib import Path

import check_challenge_inventory as inventory
import check_lean_source_state as state
import forecast_tracked_lean as build
import replay_tracked_lean as replay

check = build.check
fingerprint = build.fingerprint
BASE = replay.OUTPUT / "source-replay"
SUFFIXES = (".olean", ".olean.server", ".olean.private", ".ir")
FORMAT = 1


def sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def external_inputs(exe, project):
    """Fingerprint actual external imports. Their independent correctness is assumed."""
    packages = state.packages()
    root = build.LEAN / ".lake/packages"
    paths = []
    names = {m.casefold() for m in project}
    for folder in sorted(root.glob("*/.lake/build/lib/lean")):
        pkg = folder.relative_to(root).parts[0]
        check(pkg in packages, f"Unexpected external package: {pkg}")
        for path in folder.rglob("*"):
            if path.suffix.casefold() == ".olean":
                module = ".".join(path.relative_to(folder).with_suffix("").parts)
                check(module.casefold() not in names, f"External copy of {module}")
            if path.name.endswith((*SUFFIXES, ".so", ".dll", ".dylib")):
                paths.append(path)
    with ThreadPoolExecutor(max_workers=4) as readers:
        files = {
            path.relative_to(root).as_posix(): h
            for path, h in zip(paths, readers.map(sha, paths), strict=True)
        }
    check(files, "Missing external package objects")
    return {
        "compilerVersion": subprocess.check_output(
            [exe, "--version"], text=True
        ).strip(),
        "compilerSha256": sha(exe),
        "packageSourcesSha256": fingerprint(packages),
        "packageArtifacts": len(files),
        "packageArtifactsSha256": fingerprint(files),
    }


def plan_groups(plan, rows, additional=()):
    """Prioritize complete set checks without duplicating overlapping imports."""
    graph = plan["allPrerequisites"]
    static = plan["queries"]["static"]
    wanted = {name for row in rows.values() for name in row["names"]} | set(additional)
    candidates = {m: wanted.intersection(names) for m, names in static.items()}
    candidates = {m: names for m, names in candidates.items() if names}
    subgraphs = {m: build.closure(graph, [m]) for m in candidates}
    selected, covered, groups = set(), set(), []
    for group in range(1, 9):
        numbers = sorted(n for n in rows if min(8, (n - 1) // 8 + 1) == group)
        remaining = {n for i in numbers for n in rows[i]["names"]} - covered
        if group == 8:
            remaining.update(set(additional) - covered)
        roots = []
        while remaining:
            picks = [
                (Fraction(len(subgraphs[m] - selected), len(hit)), -len(hit), m)
                for m, names in candidates.items()
                if (hit := names & remaining)
            ]
            check(picks, f"No static audit in set {group}: {sorted(remaining)[:2]}")
            root = min(picks)[2]
            roots.append(root)
            selected.update(subgraphs[root])
            covered.update(candidates[root])
            remaining.difference_update(candidates[root])
        groups.append((numbers, roots, set(selected)))
    check(wanted <= covered, "Incomplete scheduled scope")
    return groups


def prioritized(plan, groups, through, priorities=()):
    graph = plan["allPrerequisites"]
    order, seen = [], set()

    def append(selected):
        new = selected - seen
        order.extend(m for m in plan["serialOrder"] if m in new)
        seen.update(selected)

    for group, (_, _, selected) in enumerate(groups[:through], 1):
        if group == 8:
            # Keep the published prefix unchanged. Only reorder selected jobs.
            for names in priorities:
                missing = set(names)
                for m in plan["serialOrder"]:
                    if not missing:
                        break
                    if m not in selected:
                        continue
                    hits = missing.intersection(plan["queries"]["static"].get(m, ()))
                    if hits:
                        append(build.closure(graph, [m]))
                        missing.difference_update(hits)
                check(not missing and seen <= selected, "Incomplete priority group")
        append(selected)
    if through is None:
        order.extend(m for m in plan["serialOrder"] if m not in seen)
        check(set(order) == graph.keys(), "Missing project source")
    ready = set()
    for m in order:
        check(
            m not in ready and set(graph[m]) <= ready,
            f"Invalid prerequisite order at {m}",
        )
        ready.add(m)
    return order


def object_path(work, module, suffix):
    return work.joinpath(*module.split(".")).with_suffix(suffix)


def artifact_hashes(work, module):
    return {
        suffix: sha(path)
        for suffix in SUFFIXES
        if (path := object_path(work, module, suffix)).is_file()
    }


def digest(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def check_record(record, key, expected, limits, generated):
    check(record["key"] == key, "Checkpoint belongs to different inputs")
    deps = record["axioms"]
    check(
        set(deps) == set(expected) and record["checks"] == len(expected),
        "Wrong checkpoint queries",
    )
    for name in expected:
        check(
            sorted(set(deps[name])) == deps[name]
            and set(deps[name]) <= replay.ALLOWED_AXIOMS,
            f"Unapproved checkpoint dependency for {name}",
        )
    attempts = record["runs"]
    check(0 < len(attempts) <= len(limits), "Invalid attempts")
    for i, run in enumerate(attempts):
        check(
            run["leanCapMiB"] == limits[i]
            and 0 < run["seconds"] < float("inf")
            and (run["peakWorkingSetBytes"] is None or run["peakWorkingSetBytes"] > 0)
            and run["warnings"] >= 0
            and (run["exitCode"] == 0) == (i == len(attempts) - 1),
            "Failed or inconsistent compilation",
        )
    check(
        len(record["diagnostics"]) == attempts[-1]["warnings"]
        and all(
            "warning:" in line and "declaration uses 'sorry'" not in line
            for line in record["diagnostics"]
        ),
        "Invalid warning inventory",
    )
    check(all(digest(v) for v in record["objects"].values()), "Bad object hash")
    files = set(record["objects"])
    check(
        not files if generated else ".olean" in files and files <= set(SUFFIXES),
        "Wrong project artifact set",
    )


def fetch(folder, key, work, name, names, limits, generated):
    meta = folder / "result.json"
    if not meta.exists():
        return None
    record = json.loads(meta.read_bytes())
    check_record(record, key, names, limits, generated)
    for suffix, digest in record["objects"].items():
        target = object_path(work, name, suffix)
        target.parent.mkdir(parents=True, exist_ok=True)
        check(not target.exists(), f"Duplicate artifact for {name}")
        shutil.copyfile(folder / ("module" + suffix), target)
        check(sha(target) == digest, f"Changed output for {name}")
    return record


def publish(folder, record, work, name):
    """Publish a whole successful compilation or nothing."""
    folder.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        stage = Path(tmp) / "complete"
        stage.mkdir()
        for suffix in record["objects"]:
            shutil.copyfile(
                object_path(work, name, suffix), stage / ("module" + suffix)
            )
        (stage / "result.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        stage.rename(folder)


def generated_source(job):
    return (
        "\n".join(
            [f"import {m}" for m in job["imports"]]
            + [f"#print axioms {n}" for n in job["names"]]
        )
        + "\n"
    )


def inputs():
    plan = json.loads(replay.PLAN.read_bytes())
    forecast = json.loads(build.TARGET.read_bytes())
    replay.checked_scope(plan, forecast, "all")
    report, rows = inventory.check_all()
    check(
        report == json.loads(inventory.TARGET.read_bytes()), "Changed claim inventory"
    )
    registration = replay.current_registration(forecast, plan["queries"])
    snapshot = json.loads(state.RECEIPT.read_bytes())
    check(
        snapshot["passed"]
        and not snapshot["violations"]
        and snapshot["sourceAndGitPinsSha256"] == forecast["sourceAndGitPinsSha256"],
        "Source preflight is stale",
    )
    return plan, forecast, registration, rows, snapshot


def source_snapshot(plan, modules, directory):
    paths = {m: build.module_file(m) for m in modules}
    replay.check_pins(paths, plan["sourcePins"])
    for path in [*paths.values(), *build.CONFIG_FILES]:
        data = build.normalize_lf((build.ROOT / path).read_bytes())
        check(
            sha256(data).hexdigest() == plan["sourcePins"][path]["sha256Lf"],
            f"Changed input {path}",
        )
        target = directory / Path(path).relative_to("lean")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return paths


def job_key(base, name, source, needs, expected, limits):
    return fingerprint([FORMAT, base, name, source, needs, expected, limits])


def recipes(plan, modules, generated, config):
    libraries = {lib["name"]: lib for lib in config["lean_lib"]}
    for m in modules:
        yield (
            m,
            plan["allPrerequisites"][m],
            plan["queries"]["static"].get(m, []),
            replay.caps(libraries[m], config),
            None,
        )
    for i, job in enumerate(generated):
        name = f"GeneratedClosureQuery{i:04d}"
        check(name not in libraries, "Generated name shadows a project module")
        yield (
            name,
            job["imports"],
            job["names"],
            replay.caps({}, config),
            generated_source(job),
        )


def execute(
    plan,
    modules,
    generated,
    source,
    work,
    exe,
    base,
    objects,
    *,
    exact,
    verify_only=False,
):
    config = tomllib.loads((source / "lakefile.toml").read_text(encoding="utf-8"))
    env = replay.isolated_env(work)
    outputs, dependencies, reused = {}, {}, 0
    count = len(modules) + len(generated)
    for name, parents, expected, limits, text in recipes(
        plan, modules, generated, config
    ):
        audit = text is not None
        check(name not in outputs, "Duplicate compiler job")
        path = object_path(work if audit else source, name, ".lean")
        if audit:
            path.write_text(text, encoding="utf-8", newline="\n")
        key = job_key(
            base,
            name,
            sha(path),
            {m: fingerprint(outputs[m]) for m in parents},
            expected,
            limits,
        )
        dest = objects / key[:2] / key[2:]
        record = fetch(dest, key, work, name, expected, limits, audit)
        restored = record is not None
        if restored:
            reused += 1
        else:
            check(not verify_only, f"Unbuilt module: {name}")
            print(f"{len(outputs) + 1}/{count} {name}", flush=True)
            out, attempts = replay.compile_one(
                exe, work, env, name, limits, audit, source_root=source
            )
            hits = replay.exact_queries(out, expected)
            record = {
                "key": key,
                "checks": len(expected),
                "axioms": hits,
                "runs": attempts,
                "objects": artifact_hashes(work, name),
                "diagnostics": [
                    line.replace(str(source), "src").replace(str(work), "obj")
                    for line in out.splitlines()
                    if "warning:" in line
                ],
            }
            check_record(record, key, expected, limits, audit)
        for n, value in record["axioms"].items():
            if n in exact:
                check(value == exact[n], f"Exact axiom list changed for {n}")
            check(dependencies.setdefault(n, value) == value, f"Conflicting query: {n}")
        if not restored:
            publish(dest, record, work, name)
        outputs[name] = record

    return outputs, dependencies, reused


def summary(outputs):
    attempts = [a for item in outputs.values() for a in item["runs"]]
    peaks = [
        a["peakWorkingSetBytes"]
        for a in attempts
        if a["peakWorkingSetBytes"] is not None
    ]
    return {
        "compilerJobs": len(outputs),
        "queries": sum(item["checks"] for item in outputs.values()),
        "warnings": sum(a["warnings"] for a in attempts),
        "retries": len(attempts) - len(outputs),
        "serialSeconds": round(sum(a["seconds"] for a in attempts), 3),
        "peakWorkingSetBytes": max(peaks, default=None),
    }


def supporting(through):
    if through is not None and through < 8:
        return {}
    groups = replay.current_support()
    check(groups, "Missing supporting proof groups")
    return groups


def scope(plan, rows, registration, through, support):
    check(through is None or 1 <= through <= 8, "Invalid set")
    groups = plan_groups(plan, rows, replay.support_union(support))
    priorities = [
        support[label]
        for label in ("counterexamples47and48", "scalar66")
        if label in support
    ]
    modules = prioritized(plan, groups, through, priorities)
    generated = plan["queries"]["generated"] if through is None else []
    selected = [n for nums, _, _ in groups[:through] for n in nums]
    names = {name for n in selected for name in rows[n]["names"]}
    expected = {name: registration[1][name] for name in sorted(names)}
    for name, used in replay.support_union(support).items():
        check(
            expected.get(name, used) == used, f"Conflicting supporting list for {name}"
        )
    if through is None:
        check(expected == registration[1], "Different registered names")
    return modules, generated, selected, expected


def context(plan, ref, state_record, externals):
    check(
        externals["packageSourcesSha256"] == fingerprint(state_record["packages"]),
        "Package sources differ from the preflight",
    )
    check(
        externals["packageArtifacts"] > 0
        and digest(externals["packageArtifactsSha256"])
        and digest(externals["compilerSha256"])
        and externals["compilerVersion"],
        "Missing compiler or package identity",
    )
    return fingerprint([plan["toolchain"], ref["configurationSha256Lf"], externals])


def evidence(data, through, externals, records, axioms, support):
    plan, ref, registration, rows, _ = data
    modules, generated, selected, expected = scope(
        plan, rows, registration, through, support
    )
    jobs = plan["queries"]
    paths = {m: build.module_file(m) for m in modules}
    result = replay.compare_registered((registration[0], expected), axioms)
    measured = summary(records)
    selected_static = {m: jobs["static"][m] for m in modules if m in jobs["static"]}
    selected_jobs = (
        jobs if through is None else {"static": selected_static, "generated": generated}
    )
    receipt = {
        "passed": True,
        "toolchain": plan["toolchain"],
        "externalInputs": externals,
        "throughSet": through,
        "allTrackedProjectModules": through is None,
        "prebuiltProjectImports": 0,
        "openChallenges": sorted(set(range(1, 67)) - rows.keys()),
        "registeredRows": selected,
        "scopedComparison": result,
        "compilerFormat": FORMAT,
        "sourcePins": {
            p: plan["sourcePins"][p] for p in [*paths.values(), *build.CONFIG_FILES]
        },
        "queryScheduleSha256": fingerprint(selected_jobs),
        "serialOrder": modules,
        "summary": {**measured, "modules": len(modules), "distinctNames": len(axioms)},
        "axioms": axioms,
        "jobs": {
            k: {j: v for j, v in record.items() if j != "axioms"}
            for k, record in records.items()
        },
        "limits": [
            "Verified project-source checkpoints can span invocations.",
            "Prebuilt Lean and external package objects are assumed.",
            "Native behavior, source laws and release status remain separate.",
        ],
    }
    if through is None or through == 8:
        check(support, "Missing supporting proof groups")
        receipt["supportingComparison"] = replay.compare_support(
            support, expected, axioms
        )
    if through is None:
        check(
            selected_static == jobs["static"]
            and generated == jobs["generated"]
            and len(axioms) == ref["scanner"]["queryNamesRoundTripped"],
            "Incomplete combined replay",
        )
    return receipt


def audit(receipt, through):
    """Check a published record against current sources without reusing its objects."""
    if not __debug__:
        raise RuntimeError("The Lean source inspector requires assertions")
    data = inputs()
    plan, ref, registration, rows, state_record = data
    support = supporting(through)
    modules, generated, _, _ = scope(plan, rows, registration, through, support)
    replay.check_pins({m: build.module_file(m) for m in modules}, plan["sourcePins"])
    config = tomllib.loads((build.LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    externals = receipt["externalInputs"]
    base = context(plan, ref, state_record, externals)
    records, axioms = {}, {}
    for name, parents, names, limits, text in recipes(plan, modules, generated, config):
        src = (
            plan["sourcePins"][build.module_file(name)]["sha256Lf"]
            if text is None
            else sha256(text.encode("utf-8")).hexdigest()
        )
        key = job_key(
            base,
            name,
            src,
            {m: fingerprint(records[m]) for m in parents},
            names,
            limits,
        )
        answers = {n: receipt["axioms"][n] for n in names}
        record = {**receipt["jobs"][name], "axioms": answers}
        check_record(record, key, names, limits, text is not None)
        axioms.update(answers)
        records[name] = record
    check(
        evidence(data, through, externals, records, axioms, support) == receipt,
        "Replay evidence does not match the selected schedule",
    )
    print(f"Receipt matches the tracked schedule and sources. {receipt['summary']}")


def run(through=None, verify_only=False, *, series=None):
    if not __debug__:
        raise RuntimeError("The Lean source inspector requires assertions")
    directory = BASE
    if series is not None:
        check(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", series), "Invalid series name")
        directory = BASE / f"series-{series}"
    directory.mkdir(parents=True, exist_ok=True)
    data = inputs()
    plan, ref, registration, rows, state_record = data
    support = supporting(through)
    modules, generated, _, expected = scope(plan, rows, registration, through, support)
    print(
        f"{len(modules)} modules for {len(expected)} registered names",
        flush=True,
    )
    exe = build.toolchain_path(plan["toolchain"], None)
    externals = external_inputs(exe, plan["allPrerequisites"])
    base = context(plan, ref, state_record, externals)
    with tempfile.TemporaryDirectory(prefix="run-", dir=directory) as tmp:
        source, work = Path(tmp) / "src", Path(tmp) / "obj"
        source.mkdir()
        work.mkdir()
        paths = source_snapshot(plan, modules, source)
        if through is None:
            # Batching follows Git tree order, independently of compiler priority.
            _, tracked = build.sources()
            check(tracked == paths, "Changed tracked project modules")
            _, current, scanner = build.proof_inventory(tracked, plan["projectImports"])
            check(
                current == plan["queries"] and scanner == ref["scanner"],
                "Different full query inventory",
            )
        records, axioms, reused = execute(
            plan,
            modules,
            generated,
            source,
            work,
            exe,
            base,
            directory / "objects",
            exact=expected | replay.support_union(support),
            verify_only=verify_only,
        )
        for m in modules:
            check(
                artifact_hashes(work, m) == records[m]["objects"],
                f"Altered compiler object: {m}",
            )
            check(
                sha(object_path(source, m, ".lean"))
                == plan["sourcePins"][paths[m]]["sha256Lf"],
                f"Altered isolated source: {m}",
            )
    replay.check_pins(paths, plan["sourcePins"])
    check(
        inputs() == data
        and supporting(through) == support
        and external_inputs(exe, plan["allPrerequisites"]) == externals,
        "Inputs changed during build",
    )
    receipt = evidence(data, through, externals, records, axioms, support)
    tag = "all" if through is None else f"through-{through}"
    target = directory / f"{tag}.json"
    if verify_only:
        check(json.loads(target.read_bytes()) == receipt, "Different replay evidence")
    else:
        temp = target.with_suffix(".tmp")
        temp.write_text(
            json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        temp.replace(target)
    print(
        f"{tag}: {reused} restored, {len(records) - reused} new. {receipt['summary']}",
        flush=True,
    )
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["run", "verify"])
    parser.add_argument(
        "--through-set",
        type=int,
        choices=range(1, 9),
        help="Select registered rows through this set. Omit for all files.",
    )
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument(
        "--series",
        help="Separate local checkpoints. Use a new name to start from empty storage.",
    )
    choice.add_argument(
        "--receipt",
        type=Path,
        help="Check a receipt against source pins and planned jobs only.",
    )
    args = parser.parse_args()
    if args.receipt is not None:
        if args.mode != "verify":
            parser.error("--receipt is only available with verify")
        audit(json.loads(args.receipt.read_bytes()), args.through_set)
    else:
        run(args.through_set, args.mode == "verify", series=args.series)


if __name__ == "__main__":
    main()
