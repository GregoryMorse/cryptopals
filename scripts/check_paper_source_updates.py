"""Recheck the registered paper clauses after changes to their Lean inputs.

The historical paper map stays immutable. Rebuild its entire reverse dependency
closure for changed files, using prebuilt objects outside that closure.
"""

import argparse
import json
import os
import subprocess
import tempfile
import time
from collections import Counter
from graphlib import TopologicalSorter
from hashlib import sha256
from pathlib import Path

from audit_mathematics_source_graph import (
    BENCH,
    LEAN,
    ROOT,
    committed_lean_files,
    fingerprint,
    git,
    inspect_headers,
    normalize_lf,
    relative,
    source_path,
    toolchain_path,
)
from check_lean_components import peak_working_set
from check_paper_clause_coverage import SCOPE
from check_paper_clause_coverage import check as check_paper_map
from check_proof_coverage import (
    ALLOWED_AXIOMS,
    DEPENDENCIES,
    EXCEPTION_MEMORY_MIB,
    LEAN_MEMORY_MIB,
    THEOREM,
    lean_path,
    model_namespace,
    reject_unproved_markers,
    without_comments,
)

HISTORY = "21e211b8a72de86c5fb994166886be811a1d3467"
RECEIPT = BENCH / "paper-source-updates.json"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reverse_closure(graph, changed):
    affected = set(changed)
    for name in TopologicalSorter(graph).static_order():
        if affected.intersection(graph[name]):
            affected.add(name)
    return {name: sorted(set(graph[name]) & affected) for name in sorted(affected)}


def run_compiler(exe, work, name, audit=False, *, imports=None):
    source = (work if audit else LEAN) / f"{name}.lean"
    search = [str(work)]
    if imports is not None:
        search.append(str(imports.resolve(strict=True)))
    search.append(lean_path())
    env = dict(os.environ, LEAN_NUM_THREADS="1", LEAN_PATH=os.pathsep.join(search))
    for limit in (LEAN_MEMORY_MIB, EXCEPTION_MEMORY_MIB):
        args = [str(exe), "-M", str(limit), f"--root={source.parent}"]
        if not audit:
            args.extend(["-o", str(work / f"{name}.olean")])
        start = time.monotonic()
        with subprocess.Popen(
            [*args, str(source)],
            cwd=LEAN,
            env=env,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as run:
            out, err = run.communicate()
            peak = peak_working_set(run)
        if (
            run.returncode
            and limit == LEAN_MEMORY_MIB
            and "excessive memory consumption" in err
        ):
            print(f"{name} requires memory retry", flush=True)
            continue
        if run.returncode or err.strip() or "declaration uses 'sorry'" in out:
            raise RuntimeError(f"{name} failed\n{err[-1500:]}\n{out[-2000:]}")
        return out, {
            "seconds": round(time.monotonic() - start, 3),
            "leanCapMiB": limit,
            "peakWorkingSetBytes": peak,
            "warnings": out.count("warning:"),
        }
    raise RuntimeError(f"No successful compilation of {name}")


def source_plan(scope, before, current, exe):
    paths = {m: relative(source_path(m)) for m in scope["importGraph"]}
    require(set(paths.values()) == set(scope["sourceSha256"]), "Unmatched module paths")
    changed = {m for m, path in paths.items() if before[path] != current[path]}
    affected = reverse_closure(scope["importGraph"], changed)
    order = list(TopologicalSorter(affected).static_order())
    require(order, "No changed sources")
    headers = inspect_headers(exe, [paths[m] for m in order])
    local = {path[5:-5].replace("/", ".") for path in current if path.endswith(".lean")}
    declarations = {}
    for module, header in zip(order, headers, strict=True):
        imports = {item["module"] for item in header["imports"]}
        require(
            imports & local == set(scope["importGraph"][module]),
            f"New import edge for {module}",
        )
        for external in imports - local:
            require(not source_path(external).is_file(), f"Untracked import {external}")
        code = without_comments((ROOT / paths[module]).read_text(encoding="utf-8"))
        reject_unproved_markers(paths[module], code)
        names = THEOREM.findall(code)
        if names:
            namespace = model_namespace(code, paths[module])
            for name in names:
                qualified = f"{namespace}.{name}"
                require(qualified not in declarations, f"Duplicate theorem {qualified}")
                declarations[qualified] = paths[module]
    return changed, paths, order, declarations


def compatibility_source():
    """Name the three earlier definitions verbatim in their original namespaces."""
    lines = [
        "import YunSource63",
        "set_option autoImplicit false",
        "set_option maxRecDepth 10000",
    ]
    names = []
    for module, definitions in [
        ("GF128WordSquareFree", ["yunStep", "yunInitial"]),
        ("YunSource63", ["emitted"]),
    ]:
        namespace = f"Cryptopals.{module}"
        lines.append("namespace " + namespace)
        lines.append("open GF128WordPolynomial GF128WordDivision GF128WordGCD")
        if module == "YunSource63":
            lines.append("open GF128WordSquareFree")
        archived = normalize_lf(git("show", HISTORY + f":lean/{module}.lean")).decode(
            "utf-8"
        )
        for name in definitions:
            head = f"def {name} "
            require(
                archived.count("\n" + head) == 1,
                f"Missing historical definition {name}",
            )
            old = archived.split("\n" + head, 1)[1].split("\n\n", 1)[0]
            lines.append(f"def archived_{name} {old}")
            lines.append(
                f"theorem unchanged_{name} : @{name} = @archived_{name} := rfl"
            )
            names.append(f"{namespace}.unchanged_{name}")
        lines.append("end " + namespace)
    lines.extend(f"#print axioms {name}" for name in names)
    return "\n\n".join(lines) + "\n", names


def check_compatibility(exe, work):
    source, names = compatibility_source()
    (work / "AuditSharing.lean").write_text(source, encoding="utf-8", newline="\n")
    output, audit = run_compiler(exe, work, "AuditSharing", audit=True)
    require(
        [name for name, _ in DEPENDENCIES.findall(output)] == names,
        f"Missing compatibility proof: {output[-1500:]}",
    )
    return {
        "generatedSourceSha256Lf": sha256(source.encode()).hexdigest(),
        "definitionalEqualities": names,
        "axioms": {
            name: sorted(x.strip() for x in raw.split(",") if x.strip())
            for name, raw in DEPENDENCIES.findall(output)
        },
        "run": audit,
    }


def replay(exe, order, declarations, scope):
    names = sorted(declarations)
    require(names, "Empty query")
    runs = {}
    with tempfile.TemporaryDirectory(prefix="lean-paper-replay-") as raw:
        work = Path(raw)
        for i, module in enumerate(order, 1):
            _, runs[module] = run_compiler(exe, work, module)
            if i % 10 == 0 or i == len(order):
                print(f"Compiled {i}/{len(order)}", flush=True)
        sharing = check_compatibility(exe, work)
        queries = [f"import {m}" for m in order] + [f"#print axioms {n}" for n in names]
        (work / "AuditUpdates.lean").write_text(
            "\n".join(queries) + "\n", encoding="utf-8"
        )
        output, audit = run_compiler(exe, work, "AuditUpdates", audit=True)
    found = DEPENDENCIES.findall(output)
    require(
        [name for name, _ in found] == names,
        "Missing, duplicate or reordered axiom query",
    )
    axioms = {}
    for name, raw in found:
        used = {value.strip() for value in raw.split(",") if value.strip()}
        require(used <= ALLOWED_AXIOMS, f"Unexpected axioms for {name}: {used}")
        if name in scope["axiomDependencies"]:
            require(
                used == set(scope["axiomDependencies"][name]),
                f"Changed axioms for {name}",
            )
        axioms[name] = sorted(used)
    return axioms, {"modules": runs, "audit": audit, "sharing": sharing}


MIXED = BENCH / "paper-checkout-lines.json"


def restore_checkout(lf, layout):
    """Apply one-based inclusive exceptions to the default line ending."""
    require(layout["default"] in {"LF", "CRLF"}, "Unknown line ending")
    lines = lf.split(b"\n")
    default = layout["default"] == "CRLF"
    previous = 0
    for start, end in layout["invert"]:
        require(previous < start <= end < len(lines), "Invalid line-ending range")
        previous = end
    invert = {i for start, end in layout["invert"] for i in range(start, end + 1)}
    require(0 < len(invert) < len(lines) - 1, "Expected mixed line endings")
    return (
        b"".join(
            line + (b"\r\n" if default != (i in invert) else b"\n")
            for i, line in enumerate(lines[:-1], 1)
        )
        + lines[-1]
    )


def git_sources(paths, before):
    """Stream normalized blobs using a single Git subprocess."""
    with tempfile.TemporaryFile() as batch:
        for path in paths:
            batch.write((before[path] + "\n").encode("ascii"))
        batch.seek(0)
        with subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=ROOT,
            stdin=batch,
            stdout=subprocess.PIPE,
        ) as proc:
            try:
                for path in paths:
                    oid, kind, size = proc.stdout.readline().decode("ascii").split()
                    require(
                        oid == before[path] and kind == "blob",
                        f"Missing historical file {path}",
                    )
                    raw = proc.stdout.read(int(size))
                    require(
                        proc.stdout.read(1) == b"\n", f"Invalid Git response for {path}"
                    )
                    yield path, normalize_lf(raw)
            except BaseException:
                proc.kill()
                raise
            require(proc.wait() == 0, "Historical Git batch failed")


def original_sources(scope, before):
    """Match the historical SHA-256 digests with Git, allowing CRLF transport."""
    layouts = json.loads(MIXED.read_bytes())
    require(
        layouts.keys() <= scope["sourceSha256"].keys(),
        "Line endings outside the paper map",
    )
    for path, lf in git_sources(sorted(scope["sourceSha256"]), before):
        options = (
            (restore_checkout(lf, layouts[path]),)
            if path in layouts
            else (lf, lf.replace(b"\n", b"\r\n"))
        )
        require(
            any(
                sha256(data).hexdigest() == scope["sourceSha256"][path]
                for data in options
            ),
            f"Unmatched paper source: {path}",
        )
        yield path, lf.decode("utf-8")


def declaration_links(scope, before, current, paths, order, declarations):
    references = {}
    affected_paths = {paths[m] for m in order}
    impacted, changed_bodies, curve = set(), set(), set()
    affected_clauses, curve_clauses = set(), set()
    papers = Counter()
    for clause in scope["resultBundles"]:
        for item in clause["exactDeclarations"]:
            name, path = item["name"], item["source"]
            text = item.get("exactDeclarationBlock", item.get("exactDeclaration"))
            references.setdefault(path, []).append((name, text.replace("\r\n", "\n")))
            if clause["paperId"] in {"P28", "P29", "P30", "P30a"}:
                curve.add(name)
                curve_clauses.add(clause["id"])
            if path in affected_paths:
                require(
                    declarations.get(name) == path,
                    f"Unresolved current declaration {name}",
                )
                impacted.add(name)
                affected_clauses.add(clause["id"])
                papers[clause["paperId"]] += 1
    for path, old in original_sources(scope, before):
        if before[path] == current[path]:
            new = old
        else:
            new = normalize_lf(git("show", "HEAD:" + path)).decode("utf-8")
        for name, block in references.get(path, []):
            require(
                old.count(block) == 1, f"Original block is missing or ambiguous: {name}"
            )
            if old == new or new.count(block) == 1:
                continue
            signature, marker, _ = block.partition(":= by")
            require(
                marker and new.count(signature + marker) == 1,
                f"Review a changed statement: {name}",
            )
            require(name in impacted, f"Unregistered change to {name}")
            changed_bodies.add(name)
    return {
        "mappedSources": len(references),
        "declarationReferences": sum(map(len, references.values())),
        "mappedNames": len(scope["resultMappedTheoremNames"]),
        "changedProofTextWithStatementRetained": sorted(changed_bodies),
        "affectedClauses": sorted(affected_clauses),
        "affectedReferencesByPaper": dict(sorted(papers.items())),
        "affectedMappedNames": len(impacted),
        "affectedMappedNamesSha256": fingerprint(sorted(impacted)),
        "curveClauses": sorted(curve_clauses),
        "curveMappedNames": len(curve),
        "curveMappedNamesSha256": fingerprint(sorted(curve)),
        "curveNamesRequiringRecheck": sorted(curve & impacted),
    }


ERRATA_HISTORY = "ba7eb0496e49a14690edad125bab0aa9632412e7"
ERRATA = BENCH / "errata-evidence-reconciliation.json"


def check_edition_bytes(editions):
    """Optional offline verification. Do not fetch any external document."""
    for name, row in editions.items():
        path = (ROOT / row["path"]).resolve()
        require(
            path.is_relative_to(ROOT) and path.is_file(),
            f"Missing local edition {name}",
        )
        require(
            sha256(path.read_bytes()).hexdigest() == row["sha256"],
            f"Edition changed: {name}",
        )
    return len(editions)


def errata_links(scope):
    """Check archived inputs, names and classifications separately from live prose."""
    raw = normalize_lf(ERRATA.read_bytes())
    prior = json.loads(raw)
    require(prior["passed"] and prior["pureMathematicsOnly"], "Invalid errata snapshot")
    live_prose = []
    for path, digest in prior["inputSha256Lf"].items():
        old = normalize_lf(git("show", ERRATA_HISTORY + ":" + path))
        require(sha256(old).hexdigest() == digest, f"Unmatched errata source {path}")
        if old != normalize_lf((ROOT / path).read_bytes()):
            require(path.endswith(".md"), f"Changed errata input {path}")
            live_prose.append(path)
    p17 = json.loads((BENCH / "paper-scope-p16-p18.json").read_bytes())
    p20 = json.loads((BENCH / "paper-scope-p19-p20.json").read_bytes())
    require(
        prior["constructionErrataIds"]
        == p17["confirmedErrata"]
        == ["P17-E1", "P17-E2"],
        "P17 dispositions changed",
    )
    require(
        set(prior["p18QualificationTheorems"])
        <= set(scope["resultMappedTheoremNames"]),
        "P18 qualification changed",
    )
    bundles = {item["id"]: item["theoremNames"] for item in scope["resultBundles"]}
    linked = {}
    for old, row in zip(
        prior["md4Dispositions"], p20["errataDispositions"], strict=True
    ):
        label = row["id"]
        require(
            label not in linked
            and all(
                old[key] == row[key]
                for key in ("id", "classification", "resultBundleIds")
            ),
            f"Disposition mismatch {label}",
        )
        names = {name for key in row["resultBundleIds"] for name in bundles[key]}
        require(
            names == set(old["mappedExactTheoremNames"]) and names,
            f"Errata names changed: {label}",
        )
        linked[label] = sorted(names)
    unresolved = [
        row["id"]
        for row in prior["md4Dispositions"]
        if row["classification"] == "unresolved-layout-or-transcription"
    ]
    require(
        len(linked) == 14 and unresolved == prior["md4UnresolvedObservationIds"],
        "Errata scope changed",
    )
    return {
        "historicalCommit": ERRATA_HISTORY,
        "historicalInputs": len(prior["inputSha256Lf"]),
        "receiptSha256Lf": sha256(raw).hexdigest(),
        "changedProseOutsidePinCheck": sorted(live_prose),
        "dispositions": len(linked),
        "nameLinksSha256": fingerprint(linked),
        "distinctNames": len({n for group in linked.values() for n in group}),
        "unresolvedObservations": unresolved,
        "unverifiedEditions": prior["retainedIndexedEditionsRawAndVisualOpen"],
        "p18RawEditionOpen": prior["p18RawEditionOpen"],
        "challengePublicEditionAttributionOpen": prior[
            "challengePublicEditionAttributionOpen"
        ],
    }


def plan():
    if not __debug__:
        raise RuntimeError("The paper map checker requires Python assertions")
    check_paper_map()
    require(
        not git("diff", "--name-only", "HEAD", "--", "lean"), "Uncommitted Lean changes"
    )
    raw = normalize_lf((ROOT / SCOPE).read_bytes())
    require(
        raw == normalize_lf(git("show", HISTORY + ":" + SCOPE)),
        "Historical paper map changed",
    )
    scope = json.loads(raw)
    before, current = committed_lean_files(HISTORY), committed_lean_files("HEAD")
    pin = (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip()
    require(pin == "leanprover/lean4:v4.35.0-rc3", "Unexpected toolchain")
    exe = toolchain_path(pin, None)
    changed, paths, order, decl = source_plan(scope, before, current, exe)
    links = declaration_links(scope, before, current, paths, order, decl)
    pins = {path: current[path] for path in paths.values()}
    report = {
        "historicalCommit": HISTORY,
        "toolchain": pin,
        "paperMapSha256Lf": sha256(raw).hexdigest(),
        "transportMapSha256Lf": sha256(normalize_lf(MIXED.read_bytes())).hexdigest(),
        "mixedLineEndingSources": len(json.loads(MIXED.read_bytes())),
        "scopeSourceCount": len(pins),
        "scopeSourceBlobsSha256": fingerprint(pins),
        "changedSources": {paths[m]: current[paths[m]] for m in sorted(changed)},
        "declarationLinks": links,
        "errataLinks": errata_links(scope),
        "affectedModules": len(order),
        "buildOrder": order,
        "buildSourceBlobs": {module: current[paths[module]] for module in order},
        "publicNames": len(decl),
        "declarationSourcesSha256": fingerprint(decl),
        "additionalImports": sorted(
            {d for m in order for d in scope["importGraph"][m]} - set(order)
        ),
        "scope": (
            "Historical declaration text and current statements, plus a "
            "fresh build and axiom audit of the affected subgraph only."
        ),
        "limits": [
            "Existing dependency objects outside the affected group are required.",
            (
                "A statement can refer to a definition whose body changed. "
                "Equality of statement text does not prove semantic equivalence."
            ),
            (
                "Source correspondence alone does not verify the "
                "interpretations, primary editions or errata."
            ),
            (
                "The historical conditional 1/512 premise is not asserted "
                "for the accepted Challenge 66 source model."
            ),
        ],
        "freshCombinedSourceBuild": False,
        "completeF22": False,
    }
    return exe, scope, order, decl, pins, report


def check_recorded(order, decl, scope, data):
    names = sorted(decl)
    codes = data["axiomCodes"]
    require(len(codes) == len(names), "Missing recorded axiom queries")
    keys = sorted(ALLOWED_AXIOMS)
    require(data["allowedAxioms"] == keys, "Axiom key changed")
    require(
        all(c in "01234567" for c in codes) and len(keys) == 3, "Invalid axiom code"
    )
    axioms = {
        name: [key for bit, key in enumerate(keys) if int(code) & (1 << bit)]
        for name, code in zip(names, codes, strict=True)
    }
    require(
        data == summary(order, decl, scope, axioms, data["measurements"]),
        "Inconsistent query or measurement summary",
    )


def summary(order, decl, scope, axioms, measured):
    require(axioms.keys() == decl.keys(), "Incomplete compiled declarations")
    require(
        list(measured["modules"]) == order, "Missing or misordered compilation data"
    )
    for name, used in axioms.items():
        require(set(used) <= ALLOWED_AXIOMS, f"Unexpected axioms for {name}")
        if name in scope["axiomDependencies"]:
            require(
                set(used) == set(scope["axiomDependencies"][name]),
                f"Changed axioms for {name}",
            )
    source, equalities = compatibility_source()
    require(
        measured["sharing"]["generatedSourceSha256Lf"]
        == sha256(source.encode()).hexdigest()
        and measured["sharing"]["definitionalEqualities"] == equalities,
        "Compatibility checks changed",
    )
    used = measured["sharing"]["axioms"]
    require(
        list(used) == equalities
        and all(set(values) <= ALLOWED_AXIOMS for values in used.values()),
        "Invalid compatibility proof dependencies",
    )
    runs = [
        *measured["modules"].values(),
        measured["audit"],
        measured["sharing"]["run"],
    ]
    require(
        all(
            row["seconds"] >= 0
            and row["leanCapMiB"] in {LEAN_MEMORY_MIB, EXCEPTION_MEMORY_MIB}
            and row["warnings"] >= 0
            for row in runs
        ),
        "Invalid compiler measurements",
    )
    peaks = [
        row["peakWorkingSetBytes"]
        for row in runs
        if row["peakWorkingSetBytes"] is not None
    ]
    # One three-bit mask per name in sorted order. Bit i denotes the ith
    # allowed axiom, so the receipt replays every individual dependency list.
    masks = {key: 1 << bit for bit, key in enumerate(sorted(ALLOWED_AXIOMS))}
    return {
        "axiomsSha256": fingerprint(axioms),
        "axiomCodes": "".join(
            str(sum(masks[key] for key in axioms[name])) for name in sorted(decl)
        ),
        "allowedAxioms": sorted(ALLOWED_AXIOMS),
        "memoryRetries": sum(row["leanCapMiB"] > LEAN_MEMORY_MIB for row in runs),
        "peakWorkingSetBytes": max(peaks, default=None),
        "totalWarnings": sum(row["warnings"] for row in runs),
        "serialSeconds": round(sum(row["seconds"] for row in runs), 3),
        "measurements": measured,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "record", "replay"))
    parser.add_argument(
        "--local-editions",
        action="store_true",
        help="Check archived edition hashes against local files offline",
    )
    args = parser.parse_args()
    if args.local_editions:
        count = check_edition_bytes(
            json.loads(ERRATA.read_bytes())["verifiedRawPrimaryEditions"]
        )
        print(f"Matched {count} local editions by SHA-256")
    exe, scope, order, decl, pins, report = plan()
    if args.mode != "record":
        saved = json.loads(RECEIPT.read_bytes())
        require(report == saved["sourcePlan"], "Source or declaration coverage changed")
        require(saved["passed"], "Missing recorded audit result")
        check_recorded(order, decl, scope, saved["execution"])
    if args.mode != "verify":
        axioms, measured = replay(exe, order, decl, scope)
        execution = summary(order, decl, scope, axioms, measured)
        current = committed_lean_files("HEAD")
        require(
            all(current[path] == oid for path, oid in pins.items()),
            "Sources changed during replay",
        )
        require(
            not git("diff", "--name-only", "HEAD", "--", "lean"),
            "Uncommitted Lean changes",
        )
        if args.mode == "record":
            result = {"passed": True, "sourcePlan": report, "execution": execution}
            RECEIPT.write_text(
                json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
            )
        else:
            require(
                execution["axiomsSha256"] == saved["execution"]["axiomsSha256"],
                "Axioms changed",
            )
    print(
        f"{args.mode}: {len(pins)} sources, {len(order)} affected modules, "
        f"{len(decl)} names"
    )


if __name__ == "__main__":
    main()
