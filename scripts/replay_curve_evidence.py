"""Re-elaborate the curve counting proof groups and compare each axiom list.

This is a focused check with prebuilt project dependencies. The final clean
build must check the same answers independently, including all 52 declarations
for which the original receipts reported only aggregate audit information.
"""

from __future__ import annotations

import argparse
import json
import tomllib
from hashlib import sha256

import check_curve_scope_snapshot as curve
import check_scoped_replay as scoped
import forecast_tracked_lean as build
import replay_tracked_lean as replay

check = build.check
fingerprint = build.fingerprint
RECEIPT = build.BENCH / "curve-declaration-replay.json"


def baseline(snapshot):
    """The joint cost report repeats results from the three cost groups."""
    groups, expected = {}, {}
    for stem in (*curve.COST, curve.JOINT, *curve.PROOFS):
        path = build.BENCH / (stem + ".json")
        raw = build.normalize_lf(path.read_bytes())
        check(
            sha256(raw).hexdigest() == snapshot["inputsSha256Lf"][build.relative(path)],
            f"Different component receipt: {stem}",
        )
        record = json.loads(raw)
        names = record.get("theoremNames", record.get("theorems"))
        check(
            record["passed"] and names and len(names) == len(set(names)),
            f"Missing or repeated proof names in {stem}",
        )
        groups[stem] = names
        if "axiomDependencies" in record:
            group = record["axiomDependencies"]
            check(set(group) == set(names), f"Incomplete axiom inventory in {stem}")
            for n, deps in group.items():
                answer = sorted(set(deps))
                check(
                    len(deps) == len(answer)
                    and set(deps) <= replay.ALLOWED_AXIOMS
                    and expected.setdefault(n, answer) == answer,
                    f"Invalid or inconsistent historical axiom list for {n}",
                )
    cost = {n for s in curve.COST for n in groups[s]}
    check(set(groups[curve.JOINT]) <= cost, "Unbacked joint results")
    union = sorted({n for group in groups.values() for n in group})
    check(
        len(union) == snapshot["distinctRecordedProofNames"]
        and fingerprint(union) == snapshot["namesSha256"],
        "Proof union differs from curve snapshot",
    )
    return union, expected, groups


def declaration_roots(plan, names):
    declarations = plan["declarations"]
    check(set(names) <= declarations.keys(), "Missing curve declaration")
    roots = {declarations[n] for n in names}
    check(
        {n for n, m in declarations.items() if m in roots} == set(names),
        "Curve declaration files no longer match the reviewed proof groups",
    )
    static = {n for ns in plan["queries"]["static"].values() for n in ns}
    check(set(names) <= static, "Missing static query for a curve declaration")
    return roots


def inputs():
    snapshot = curve.snapshot()
    check(snapshot == json.loads(curve.RECEIPT.read_bytes()), "Stale curve snapshot")
    names, expected, groups = baseline(snapshot)
    plan = json.loads(replay.PLAN.read_bytes())
    ref = json.loads(build.TARGET.read_bytes())
    replay.checked_scope(plan, ref, "all")
    check(
        fingerprint(plan["declarations"]) == ref["scanner"]["declarationsSha256"],
        "Stale declaration map",
    )
    roots = declaration_roots(plan, names)
    rows = {59: {"names": names}}
    order = scoped.ordered_modules(plan, rows)
    paths = {m: build.module_file(m) for m in order}
    replay.check_pins(paths, plan["sourcePins"])
    pins = {
        file: plan["sourcePins"][file]
        for file in [*paths.values(), *build.CONFIG_FILES]
    }
    context = {
        "toolchain": plan["toolchain"],
        "curveSnapshotSha256Lf": sha256(
            build.normalize_lf(curve.RECEIPT.read_bytes())
        ).hexdigest(),
        "importOrderSha256": fingerprint(order),
        "sourcePinsSha256": fingerprint(pins),
        "importModules": len(order),
        "declarations": {n: plan["declarations"][n] for n in names},
        "groupSizes": {s: len(ns) for s, ns in groups.items()},
        "previouslyIndividual": len(expected),
        "newIndividualResults": sorted(set(names) - expected.keys()),
    }
    return plan, rows, expected, order, roots, context


def query(plan, rows, order, work):
    # A single query shares imports for all 42 declaration modules.
    ((roots, names),) = scoped.query_batches(plan, rows, len(order))
    name = "CurveDeclarationAudit59"
    check(name not in plan["projectImports"], "Generated module shadows a source")
    text = scoped.query_source(roots, names)
    (work / f"{name}.lean").write_text(text, encoding="utf-8", newline="\n")
    exe = build.toolchain_path(plan["toolchain"], None)
    config = tomllib.loads((build.LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    out, runs = replay.compile_one(
        exe,
        work,
        scoped.environment(work),
        name,
        replay.caps({}, config),
        generated=True,
    )
    return {
        "querySha256Lf": sha256(text.encode()).hexdigest(),
        "axioms": replay.exact_queries(out, names),
        "runs": runs,
    }


def validate(data, evidence):
    plan, rows, expected, order, roots, context = data
    check(roots <= evidence["compiled"].keys(), "Missing declaration rebuild")
    check(len(evidence["queries"]) == 1, "Expected one complete curve query")
    result, found = scoped.validate_jobs(
        plan, rows, order, context, evidence, query_limit=len(order)
    )
    check(
        all(
            used == sorted(set(used)) and set(used) <= replay.ALLOWED_AXIOMS
            for used in found.values()
        ),
        "Invalid curve axiom list",
    )
    # Only previously recorded individual lists are independent comparisons.
    comparison = replay.compare_registered(
        (context["curveSnapshotSha256Lf"], expected), found
    )
    result.update(
        {
            "scope": "Curve arithmetic, point counts, paired bounds and cost theorems.",
            "comparedToEarlierIndividualLists": comparison["distinctNames"],
            "earlierListsSha256": comparison["dependenciesSha256"],
            "distinctNames": len(found),
            "allListsSha256": fingerprint(found),
            "completeF23": False,
            "limits": [
                "Prebuilt project imports remain outside this source rebuild.",
                "New individual lists have no earlier per-name result to compare.",
                "Host correspondence and paper attribution are separate checks.",
            ],
        }
    )
    return result


def run():
    data = inputs()
    plan, rows, _, order, roots, context = data
    work, basis, compiled = scoped.compile_missing(plan, order, context, force=roots)
    answer = query(plan, rows, order, work)
    check(inputs() == data, "Curve inputs changed during replay")
    check(
        scoped.restore(work, basis["rebuilt"], fingerprint(basis)) == compiled,
        "Changed compiled objects",
    )
    prebuilt = [m for m in order if m not in compiled]
    check(
        scoped.prebuilt_pin(prebuilt) == basis["prebuiltObjectsSha256"],
        "Changed imported objects",
    )
    return validate(
        data,
        {
            "prebuiltObjectsSha256": basis["prebuiltObjectsSha256"],
            "compiled": compiled,
            "queries": [answer],
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["record", "verify"])
    args = parser.parse_args()
    if args.mode == "record":
        receipt = run()
        scoped.save(RECEIPT, receipt)
    else:
        receipt = json.loads(RECEIPT.read_bytes())
        check(validate(inputs(), receipt["evidence"]) == receipt, "Stale curve results")
    print(receipt["summary"])
    print(f"{receipt['distinctNames']} curve declarations checked")


if __name__ == "__main__":
    main()
