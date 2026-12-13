"""Recheck the registered Lean results against explicitly identified prebuilt imports.

The local build is resumable. It never writes to the existing Lake cache and
does not count as a fresh build of every project dependency.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tomllib
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest, sha256
from io import BytesIO

import check_challenge_inventory as inventory
import forecast_tracked_lean as build
import replay_tracked_lean as replay

check = build.check
fingerprint = build.fingerprint
CACHE = build.LEAN / ".lake/build/lib/lean"
OUTPUT = replay.OUTPUT / "registered-replay"
RECEIPT = build.BENCH / "registered-lean-replay.json"
SIDECARS = (".olean", ".olean.private", ".olean.server", ".ir")

# The local Lake traces still describe the earlier square-free recurrence.
# Always recompile these modules and every importer, even on a warm cache.
REBUILD = frozenset(
    {
        "GF128WordSquareFree",
        "SquareFreeDegreeBudget63",
        "YunSeparation63",
        "YunSource63",
        "PolynomialCheckedAcceptedRouteTrace63",
        "SquareFreeYunExecutionWork63",
    }
)


def object_path(folder, module):
    return folder.joinpath(*module.split(".")).with_suffix(".olean")


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def object_hashes(folder, module):
    base = object_path(folder, module)
    check(base.is_file(), f"Missing object for {module}")
    return {
        suffix: digest(path)
        for suffix in SIDECARS
        if (path := base.with_suffix(suffix)).is_file()
    }


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(path)


def ordered_modules(plan, rows):
    """Include actual import ancestors. Lake-only ordering edges are out of scope."""
    graph = plan["projectImports"]
    order, seen = [], set()
    for i in sorted(rows, key=lambda n: (n != 66, n)):
        roots = {plan["declarations"][n] for n in rows[i]["names"]}
        new = build.closure(graph, roots) - seen
        order.extend(m for m in plan["serialOrder"] if m in new)
        seen.update(new)
    ready = set()
    for m in order:
        check(m not in ready and set(graph[m]) <= ready, f"Bad import order at {m}")
        ready.add(m)
    check(ready == seen, "Incomplete import closure")
    return order


def reference_body(raw):
    """The numerical proofs moved between import schedules without new bodies."""
    return b"".join(
        line
        for line in raw.splitlines(keepends=True)
        if not line.startswith(b"import ")
    )


def reference_schedule():
    """Compare the pre-split numerical sources with the imported proof bodies."""
    older = inventory.ordered.load("rc4-host56-clean-build")
    identity = inventory.ordered.load("rc4-host56-source-body-identity")
    changed = identity["importOnlyChangedSourceFiles"]
    paths = [entry["file"] for entry in changed]
    check(
        older["passed"]
        and older["lakeFreshnessChecked"]
        and identity["passed"]
        and len(paths) == len(set(paths)) == 32
        and all(p.startswith("lean/RC4") and p.endswith(".lean") for p in paths),
        "Wrong numerical dependency history",
    )
    before = "5d0eee7167edbab952563b938508b19e401982de"
    request = "".join(f"{before}:{p}\n" for p in paths)
    records = BytesIO(
        subprocess.check_output(
            ["git", "cat-file", "--batch"], cwd=build.ROOT, input=request.encode()
        )
    )
    for entry in changed:
        path = entry["file"]
        _, kind, size = records.readline().split()
        raw = build.normalize_lf(records.read(int(size)))
        current = inventory.lf(build.ROOT / path)
        check(
            kind == b"blob"
            and records.read(1) == b"\n"
            and sha256(raw).hexdigest()
            == entry["baselineSha256"]
            == older["sourceSha256"][path]
            and sha256(current).hexdigest() == entry["currentSha256"]
            and reference_body(raw) == reference_body(current)
            and sha256(reference_body(raw)).hexdigest() == entry["unchangedBodySha256"],
            f"Different numerical declarations in {path}",
        )
    check(not records.read(1), "Extra Git blob")
    layouts = inventory.ordered.load("paper-checkout-lines")
    lean = {p: d for p, d in older["sourceSha256"].items() if p.endswith(".lean")}
    check(len(lean) == older["localDependencyModules"] == 222, "Reference source count")
    for path in lean.keys() - set(paths):
        check(
            inventory.identity(
                inventory.lf(build.ROOT / path), lean[path], layouts.get(path)
            ),
            f"Changed reference source {path}",
        )
    return len(lean) - len(paths), len(paths)


def inputs():
    reference_schedule()
    report, rows = inventory.check_all()
    check(report == json.loads(inventory.TARGET.read_bytes()), "Stale result inventory")
    plan = json.loads(replay.PLAN.read_bytes())
    ref = json.loads(build.TARGET.read_bytes())
    replay.checked_scope(plan, ref, "all")
    registration = replay.current_registration(ref, plan["queries"])
    modules = ordered_modules(plan, rows)
    paths = {m: build.module_file(m) for m in modules}
    replay.check_pins(paths, plan["sourcePins"])
    source = {
        file: plan["sourcePins"][file]
        for file in [*paths.values(), *build.CONFIG_FILES]
    }
    context = {
        "toolchain": plan["toolchain"],
        "scopedInventorySha256Lf": registration[0],
        "sourcePinsSha256": fingerprint(source),
        "importOrderSha256": fingerprint(modules),
        "importModules": len(modules),
        "mandatoryRebuildRoots": sorted(REBUILD.intersection(modules)),
        "declarationModules": report["declarationModules"],
        "scoped": report["scoped"],
        "open": report["open"],
        "references": report["references"],
    }
    return plan, rows, registration, modules, context


def check_partition(graph, modules, rebuilt):
    pending = set(rebuilt)
    check(rebuilt == [m for m in modules if m in pending], "Wrong rebuilt order")
    check(REBUILD.intersection(modules) <= pending, "Missing square-free rebuild")
    for m in modules:
        if m not in pending:
            check(
                not pending.intersection(graph[m]),
                f"Prebuilt import depends on rebuilt input: {m}",
            )


def partition(graph, modules, cache, *, force=()):
    required = set(force)
    check(required <= set(modules), "Forced rebuild outside the import closure")
    pending = set()
    for m in modules:
        if (
            m in required
            or m in REBUILD
            or pending.intersection(graph[m])
            or not object_path(cache, m).is_file()
        ):
            pending.add(m)
    rebuilt = [m for m in modules if m in pending]
    check_partition(graph, modules, rebuilt)
    check(
        all("." not in m for m in rebuilt),
        "Missing a nested dependency; build it with Lake first",
    )
    return rebuilt, [m for m in modules if m not in pending]


def prebuilt_pin(modules):
    return fingerprint({m: object_hashes(CACHE, m) for m in modules})


def environment(work):
    env = replay.isolated_env(work)
    paths = env["LEAN_PATH"].split(os.pathsep)
    paths.insert(1, str(CACHE.resolve()))
    env["LEAN_PATH"] = os.pathsep.join(paths)
    return env


def suffix_tasks(modules):
    group = []
    for name in modules:
        if not re.fullmatch(r"CompressionSuffixAdmission[0-9]{2}", name):
            break
        group.append(name)
    return group


def next_group(todo, graph, width):
    check(1 <= width <= 3, "Unsupported concurrency")
    group = suffix_tasks(todo[:width])
    if len(group) < 2:
        return todo[:1]
    check(
        all(set(graph[m]) == {"CompressionConcreteSuffix"} for m in group),
        "The suffix proofs are no longer independent",
    )
    return group


def restore(work, rebuilt, key):
    state = work / "progress.json"
    previous = {}
    if state.exists():
        saved = json.loads(state.read_bytes())
        check(saved["key"] == key, "Different cached inputs")
        previous = saved["compiled"]
    check(list(previous) == rebuilt[: len(previous)], "Incomplete resume prefix")
    for m, result in previous.items():
        check(object_hashes(work, m) == result["objects"], f"Changed local object: {m}")
    pending = rebuilt[len(previous) :]
    allowed = set(previous).union(suffix_tasks(pending[:3]) or pending[:1])
    for path in work.rglob("*.olean"):
        check(
            path.parent == work and path.stem in allowed,
            f"Unexpected local object: {path}",
        )
    return previous


def compile_missing(plan, modules, context, suffix_jobs=1, *, force=()):
    rebuilt, prebuilt = partition(plan["projectImports"], modules, CACHE, force=force)
    print(f"{len(rebuilt)} modules to compile, {len(prebuilt)} prebuilt", flush=True)
    identity = {
        **context,
        "rebuilt": rebuilt,
        "prebuiltObjectsSha256": prebuilt_pin(prebuilt),
    }
    key = fingerprint(identity)
    work = OUTPUT / key[:20]
    work.mkdir(parents=True, exist_ok=True)
    compiled = restore(work, rebuilt, key)
    print(f"Checked imports, resuming after {len(compiled)} modules", flush=True)
    config = tomllib.loads((build.LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    libraries = {lib["name"]: lib for lib in config["lean_lib"]}
    exe = build.toolchain_path(plan["toolchain"], None)
    env = environment(work)

    def compile_local(module, concurrent):
        limits = replay.caps(libraries[module], config)
        # Keep retries serial, even if a future proof unexpectedly grows.
        out, runs = replay.compile_one(
            exe, work, env, module, limits[:1] if concurrent else limits
        )
        replay.exact_queries(out, [])
        return {"objects": object_hashes(work, module), "runs": runs}

    while len(compiled) < len(rebuilt):
        group = next_group(
            rebuilt[len(compiled) :], plan["projectImports"], suffix_jobs
        )
        if len(group) > 1:
            with ThreadPoolExecutor(max_workers=len(group)) as pool:
                results = list(pool.map(lambda m: compile_local(m, True), group))
            for item in results:
                item["group"] = group
        else:
            results = [compile_local(group[0], False)]
        compiled.update(zip(group, results, strict=True))
        save(work / "progress.json", {"key": key, "compiled": compiled})
        i = len(compiled)
        warnings = sum(r["runs"][-1]["warnings"] for r in results)
        if len(group) > 1 or i == 1 or i % 20 == 0 or i == len(rebuilt) or warnings:
            print(
                f"Built {i}/{len(rebuilt)} through {group[-1]}, {warnings} warnings",
                flush=True,
            )
    return work, identity, compiled


def query_batches(plan, rows, limit=500):
    """Keep declarations together and avoid mixing unrelated large import graphs."""
    graph, declarations = plan["projectImports"], plan["declarations"]
    groups = {}
    seen = set()
    for i in sorted(rows):
        for name in rows[i]["names"]:
            if name not in seen:
                groups.setdefault(declarations[name], []).append(name)
                seen.add(name)

    jobs = []
    ancestors, roots, names = set(), [], []
    for module, members in groups.items():
        incoming = build.closure(graph, [module])
        combined = ancestors | incoming
        if roots and len(combined) > max(limit, len(ancestors), len(incoming)):
            jobs.append((roots, names))
            ancestors, roots, names = set(), [], []
        ancestors.update(incoming)
        roots.append(module)
        names.extend(members)
    if names:
        jobs.append((roots, names))
    return jobs


def query_source(roots, names):
    return (
        "".join(f"import {m}\n" for m in roots)
        + "\n"
        + "".join(f"#print axioms {n}\n" for n in names)
    )


def execute_queries(work, plan, rows, registration):
    exe = build.toolchain_path(plan["toolchain"], None)
    config = tomllib.loads((build.LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    limits = replay.caps({}, config)
    env = environment(work)
    queries = []
    for i, (roots, names) in enumerate(query_batches(plan, rows)):
        module = f"RegisteredResultQueries{i:03d}"
        check(module not in plan["projectImports"], "Audit name collision")
        query = query_source(roots, names)
        (work / f"{module}.lean").write_text(query, encoding="utf-8", newline="\n")
        out, runs = replay.compile_one(exe, work, env, module, limits, generated=True)
        deps = replay.exact_queries(out, names)
        for name in names:
            check(
                deps[name] == registration[1][name], f"Changed dependencies for {name}"
            )
        queries.append(
            {
                "querySha256Lf": sha256(query.encode()).hexdigest(),
                "axioms": deps,
                "runs": runs,
            }
        )
        print(f"Checked {len(names)} names from {len(roots)} modules", flush=True)
    return queries


def check_runs(series):
    check(series and len(series) <= 2, "Wrong compilation attempt count")
    for i, item in enumerate(series):
        peak = item["peakWorkingSetBytes"]
        check(
            item["leanCapMiB"] == (2048, 4096)[i]
            and (item["exitCode"] == 0) == (i == len(series) - 1)
            and item["seconds"] > 0
            and item["warnings"] >= 0
            and (peak is None or peak > 0),
            "Invalid compilation record",
        )


def parallel_stats(compiled, graph):
    names = list(compiled)
    sizes, upper = [1], []
    i = 0
    while i < len(names):
        record = compiled[names[i]]
        if "group" not in record:
            i += 1
            continue
        group = record["group"]
        check(
            len(group) in (2, 3)
            and group == next_group(names[i:], graph, len(group))
            and all(
                compiled[m].get("group") == group and len(compiled[m]["runs"]) == 1
                for m in group
            ),
            "Inconsistent parallel batch",
        )
        peaks = [compiled[m]["runs"][0]["peakWorkingSetBytes"] for m in group]
        sizes.append(len(group))
        if None not in peaks:
            upper.append(sum(peaks))
        i += len(group)
    return {
        "maximumConcurrentCompilers": max(sizes),
        "parallelBatches": len(sizes) - 1,
        "maxBatchSumOfProcessPeaksBytes": max(upper, default=None),
    }


def changed_dependencies(graph, order, changed):
    affected = set(changed)
    for name in order:
        if affected.intersection(graph[name]):
            affected.add(name)
    return [name for name in order if name in affected]


def earlier_inputs(revision, plan):
    """Only reuse work when the full import order, declarations and queries agree."""
    check(re.fullmatch(r"[a-f0-9]{40}", revision), "Expected a full Git commit")

    def historical(file):
        return json.loads(build.git("show", revision + ":" + build.relative(file)))

    previous = historical(RECEIPT)
    ref = historical(build.TARGET)
    current = json.loads(build.TARGET.read_bytes())
    replay.checked_scope(plan, current, "all")
    check(
        previous["passed"]
        and ref["graph"] == current["graph"]
        and ref["toolchain"] == current["toolchain"] == plan["toolchain"]
        and ref["configurationSha256Lf"] == current["configurationSha256Lf"]
        and ref["scanner"] == current["scanner"],
        "Changed graph, declaration list, query plan, configuration or toolchain",
    )
    old = previous["evidence"]
    compiled = old["compiled"]
    changed = set(
        build.git("diff", "--name-only", revision, "HEAD", "--", "lean")
        .decode()
        .splitlines()
    )
    modules = {build.module_file(m): m for m in compiled}
    check(changed and changed <= modules.keys(), "Changed sources outside the replay")
    affected = changed_dependencies(
        plan["projectImports"], compiled, {modules[p] for p in changed}
    )
    return previous, {
        "fromCommit": revision,
        "previousEvidenceSha256": fingerprint(old),
        "changedSources": sorted(changed),
        "recompiled": affected,
        "unchangedCompilations": len(compiled) - len(affected),
    }


def check_reuse(plan, evidence):
    if "reuse" not in evidence:
        return
    old, proof = earlier_inputs(evidence["reuse"]["fromCommit"], plan)
    check(proof == evidence["reuse"], "Wrong source change or dependency closure")
    before = old["evidence"]
    check(
        before["prebuiltObjectsSha256"] == evidence["prebuiltObjectsSha256"]
        and list(before["compiled"]) == list(evidence["compiled"]),
        "Different prebuilt objects or rebuilt order",
    )
    changed = set(proof["recompiled"])
    for m, record in evidence["compiled"].items():
        if m not in changed:
            check(record == before["compiled"][m], f"Unverified reuse for {m}")


def prepare_refresh(revision):
    """Rebuild the changed part first so endpoint checks can use those exact imports."""
    plan = json.loads(replay.PLAN.read_bytes())
    previous, proof = earlier_inputs(revision, plan)
    records = previous["evidence"]
    old = records["compiled"]
    names = {n for query in records["queries"] for n in query["axioms"]}
    graph = plan["projectImports"]
    closure = build.closure(graph, {plan["declarations"][n] for n in names})
    paths = {m: build.module_file(m) for m in closure}
    replay.check_pins(paths, plan["sourcePins"])
    prebuilt = sorted(closure - old.keys())
    pin = records["prebuiltObjectsSha256"]
    check(prebuilt_pin(prebuilt) == pin, "Prebuilt cache changed")
    prior = {**previous["context"], "rebuilt": list(old), "prebuiltObjectsSha256": pin}
    base = OUTPUT / fingerprint(prior)[:20]
    check(
        restore(base, list(old), fingerprint(prior)) == old, "Stale baseline checkpoint"
    )
    key = fingerprint(
        [proof, {p: plan["sourcePins"][p] for p in proof["changedSources"]}]
    )
    work = OUTPUT / ("incremental-" + key[:20])
    work.mkdir(parents=True, exist_ok=True)
    records = restore(work, list(old), key)
    changed = set(proof["recompiled"])
    env = environment(work)
    exe = build.toolchain_path(plan["toolchain"], None)
    config = tomllib.loads((build.LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    libraries = {lib["name"]: lib for lib in config["lean_lib"]}
    print(
        f"Checked {len(old)} cached objects. Rebuilding {len(changed)} modules.",
        flush=True,
    )
    for m in list(old)[len(records) :]:
        if m in changed:
            out, runs = replay.compile_one(
                exe, work, env, m, replay.caps(libraries[m], config)
            )
            replay.exact_queries(out, [])
            check(not runs[-1]["warnings"], f"Warnings remain in {m}")
            records[m] = {"objects": object_hashes(work, m), "runs": runs}
            print(f"Verified {m}", flush=True)
        else:
            for suffix in old[m]["objects"]:
                shutil.copyfile(
                    object_path(base, m).with_suffix(suffix),
                    object_path(work, m).with_suffix(suffix),
                )
            check(object_hashes(work, m) == old[m]["objects"], f"Changed copy of {m}")
            records[m] = old[m]
        save(work / "progress.json", {"key": key, "compiled": records})
    replay.check_pins(paths, plan["sourcePins"])
    print(f"Verified imports under {work}", flush=True)
    return (
        work,
        {"rebuilt": list(old), "prebuiltObjectsSha256": pin},
        records,
        key,
        proof,
    )


def validate_jobs(plan, rows, modules, context, evidence, *, query_limit=500):
    """Check compiled jobs against the planned query texts before comparing results."""
    check_reuse(plan, evidence)
    rebuilt = list(evidence["compiled"])
    check_partition(plan["projectImports"], modules, rebuilt)
    prebuilt = set(modules) - set(rebuilt)
    check(len(evidence["prebuiltObjectsSha256"]) == 64, "No prebuilt digest")
    for record in evidence["compiled"].values():
        objects = record["objects"]
        check(
            ".olean" in objects
            and set(objects) <= set(SIDECARS)
            and all(len(h) == 64 for h in objects.values()),
            "Invalid compiled object digest",
        )
        check_runs(record["runs"])
    jobs = query_batches(plan, rows, query_limit)
    queries = evidence["queries"]
    check(len(jobs) == len(queries), "Incomplete query groups")
    found = {}
    for (roots, expected), query in zip(jobs, queries, strict=True):
        check_runs(query["runs"])
        check(
            query["querySha256Lf"]
            == sha256(query_source(roots, expected).encode()).hexdigest()
            and list(query["axioms"]) == expected
            and not found.keys() & query["axioms"].keys(),
            "Changed query text, names or order",
        )
        found.update(query["axioms"])
    declared = {name for row in rows.values() for name in row["names"]}
    check(found.keys() == declared, "Different result set")
    records = [*evidence["compiled"].values(), *queries]
    runs = [r for record in records for r in record["runs"]]
    reuse = evidence.get("reuse", {})
    current = [
        evidence["compiled"][m] for m in reuse.get("recompiled", rebuilt)
    ] + queries
    peaks = [
        r["peakWorkingSetBytes"] for r in runs if r["peakWorkingSetBytes"] is not None
    ]
    result = {
        "passed": True,
        "scope": "Direct Lean queries using prebuilt imports.",
        "context": context,
        "summary": {
            **parallel_stats(evidence["compiled"], plan["projectImports"]),
            "rebuiltModules": len(rebuilt),
            "unchangedCompilationsFromPriorRun": reuse.get("unchangedCompilations", 0),
            "currentCompilationSeconds": round(
                sum(r["seconds"] for item in current for r in item["runs"]), 3
            ),
            "prebuiltModules": len(prebuilt),
            "queryGroups": len(jobs),
            "directQueryImports": len({m for roots, _ in jobs for m in roots}),
            "compilationSeconds": round(sum(r["seconds"] for r in runs), 3),
            "compilerRetries": len(runs) - len(records),
            "peakWorkingSetBytes": max(peaks, default=None),
            "warnings": sum(r["warnings"] for r in runs),
        },
        "allTrackedProjectModules": False,
        "freshProjectSources": not prebuilt,
        "allPrebuiltObjectsVerifiedAgainstSource": False,
        "nativeReleaseChecked": False,
        "evidence": evidence,
    }
    return result, found


def validate(plan, rows, registration, modules, context, evidence):
    result, found = validate_jobs(plan, rows, modules, context, evidence)
    check(found.keys() == registration[1].keys(), "Different result set")
    result["scopedComparison"] = replay.compare_registered(registration, found)
    return result


def run(suffix_jobs=1, revision=None):
    data = inputs()
    plan, rows, registration, modules, context = data
    reused = {}
    if revision:
        work, basis, compiled, key, proof = prepare_refresh(revision)
        reused["reuse"] = proof
    else:
        work, basis, compiled = compile_missing(plan, modules, context, suffix_jobs)
        key = fingerprint(basis)
    queries = execute_queries(work, plan, rows, registration)
    check(inputs() == data, "Source or inventory change during replay")
    check(
        restore(work, basis["rebuilt"], key) == compiled,
        "Changed progress",
    )
    check(
        prebuilt_pin([m for m in modules if m not in compiled])
        == basis["prebuiltObjectsSha256"],
        "Changed prebuilt objects",
    )
    receipt = validate(
        *data,
        {
            "prebuiltObjectsSha256": basis["prebuiltObjectsSha256"],
            "compiled": compiled,
            "queries": queries,
            **reused,
        },
    )
    save(RECEIPT, receipt)
    return receipt


def verify():
    receipt = json.loads(RECEIPT.read_bytes())
    check(
        validate(*inputs(), receipt["evidence"]) == receipt,
        "Stale scoped replay receipt",
    )
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["replay", "verify", "prepare"])
    parser.add_argument(
        "--reuse-from",
        metavar="COMMIT",
        help="Checked prior replay snapshot for a source-only update",
    )
    parser.add_argument(
        "--suffix-jobs",
        type=int,
        choices=(1, 2, 3),
        default=1,
        help="Parallelism for independent compression suffix proofs only",
    )
    args = parser.parse_args()
    if args.mode == "prepare":
        if not args.reuse_from:
            parser.error("prepare needs --reuse-from")
        prepare_refresh(args.reuse_from)
        return
    receipt = (
        run(args.suffix_jobs, args.reuse_from) if args.mode == "replay" else verify()
    )
    print(receipt["summary"])
    print(receipt["scopedComparison"])


if __name__ == "__main__":
    main()
