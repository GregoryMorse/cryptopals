"""Replay and register the ordered mathematical endpoints for 60 through 65."""

import argparse
import json
import tempfile
from hashlib import sha256
from pathlib import Path

import check_paper_source_updates as compiler
import forecast_tracked_lean as build
import replay_tracked_lean as replay

check = build.check
RECEIPT = build.BENCH / "ordered-results-60-65.json"
LIMITS = {
    60: (
        "Conditional finite uniform derived-value laws. "
        "No fixed primitive or physical entropy theorem."
    ),
    61: "Fixed inputs and stated work caps. Generated-prime variants are separate.",
    62: "Deterministic twenty-equation instance. No transfer to fresh draws.",
    63: "Admitted finite byte domain and the specified whole-run bit charges.",
    64: "Exact observation and selector model on admitted inputs.",
    65: "Both modeled observation branches and the specified bit-work measure.",
}


def load(name):
    return json.loads((build.BENCH / (name + ".json")).read_bytes())


def endpoints():
    fixed62 = "Cryptopals.ConcreteChallenge62WholeMath."
    work = load("gcm63-whole-run-work63-proofs")
    return {
        60: load("twist60-whole-math-proofs")["wholeTheorems"],
        61: [
            "Cryptopals.ConcreteChallenge61ResultReceipt.fixed_result_failure_and_caps"
        ],
        62: [
            fixed62 + n
            for n in ("fixed_result", "fixed_bad_empty", "fixed_failure_zero")
        ],
        63: [
            *load("gcm63-whole-accounted-byte-route-bit-work")["theorems"],
            work["callCountTheorem"],
            work["theorem"],
        ],
        64: load("gcm64-source-result-join64")["theoremNames"],
        65: load("gcm65-whole-bit-work65-proofs")["theorems"],
    }


def group(plan, number, names):
    """Only import edges can expose declarations to a query."""
    check(names and len(set(names)) == len(names), "Empty or repeated query")
    audits = {
        module: sorted(set(names).intersection(queries))
        for module, queries in plan["queries"]["static"].items()
        if set(names).intersection(queries)
    }
    check(
        set(names) == {n for matches in audits.values() for n in matches},
        f"Missing static query in {number}",
    )
    graph = plan["projectImports"]
    roots = {m for a in audits for m in graph[a]}
    order = [m for m in plan["serialOrder"] if m in roots]
    check(roots and len(order) == len(roots), f"Invalid imports for {number}")
    closure = build.closure(graph, audits)
    pins = {
        build.module_file(m): plan["sourcePins"][build.module_file(m)]
        for m in sorted(closure)
    }
    audit = "".join(f"import {m}\n" for m in order)
    audit += "\n" + "".join(f"#print axioms {n}\n" for n in names)
    return (
        {
            "challenge": number,
            "round": f"F{number - 45}",
            "boundary": LIMITS[number],
            "orderedNames": names,
            "staticAudits": sorted(audits),
            "recompiledModules": order,
            "importClosureWithAudits": len(pins),
            "sourcePinsSha256": build.fingerprint(pins),
            "querySha256Lf": sha256(audit.encode()).hexdigest(),
        },
        audit,
        closure,
    )


def execute(exe, entry, query, imports=None):
    number = entry["challenge"]
    measurements = {}
    with tempfile.TemporaryDirectory(prefix=f"lean-result-{number}-") as folder:
        work = Path(folder)
        for module in entry["recompiledModules"]:
            _, detail = compiler.run_compiler(exe, work, module, imports=imports)
            measurements[module] = detail
            print(f"{number} {module} {detail}", flush=True)
        name = f"ResultAudit{number}"
        (work / f"{name}.lean").write_text(query, encoding="utf-8", newline="\n")
        out, measurement = compiler.run_compiler(
            exe, work, name, audit=True, imports=imports
        )
        deps = replay.exact_queries(out, entry["orderedNames"])
    return {"build": measurements, "query": measurement, "axioms": deps}


def check_execution(entry, run):
    names = entry["orderedNames"]
    check(list(run["axioms"]) == names, "Missing or reordered results")
    check(list(run["build"]) == entry["recompiledModules"], "Wrong module order")
    for item in [*run["build"].values(), run["query"]]:
        check(
            item["warnings"] == 0
            and item["seconds"] > 0
            and item["leanCapMiB"]
            in {compiler.LEAN_MEMORY_MIB, compiler.EXCEPTION_MEMORY_MIB},
            "Invalid compilation record",
        )
    for used in run["axioms"].values():
        check(set(used) <= compiler.ALLOWED_AXIOMS, "Unexpected axiom")


def audit(plan, fresh=False, *, imports=None):
    forecast = json.loads(build.TARGET.read_bytes())
    replay.checked_scope(plan, forecast, "all")
    jobs = [group(plan, number, names) for number, names in endpoints().items()]
    inputs = {m: build.module_file(m) for _, _, closure in jobs for m in closure}
    replay.check_pins(inputs, plan["sourcePins"])
    exe = build.toolchain_path(plan["toolchain"], None) if fresh else None
    archived = None if fresh else json.loads(RECEIPT.read_bytes())
    results = []
    for index, (entry, query, _) in enumerate(jobs):
        if fresh:
            run = execute(exe, entry, query, imports)
        else:
            run = archived["results"][index]["execution"]
        check_execution(entry, run)
        results.append({**entry, "execution": run})
        if fresh:
            print(
                f"{entry['round']} checked {len(entry['orderedNames'])} names",
                flush=True,
            )
    data = {
        "passed": True,
        "toolchain": plan["toolchain"],
        "limits": (
            "Fresh endpoints with prebuilt imports. "
            "Final combined audit and native checks remain open."
        ),
        "frozenRelease": False,
        "results": results,
    }
    if fresh:
        replay.check_pins(inputs, plan["sourcePins"])
        RECEIPT.write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        check(archived == data, "Ordered evidence differs from the current plan")

    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "replay"))
    parser.add_argument(
        "--imports",
        type=Path,
        help="Prebuilt import directory before the Lake cache for replay",
    )
    args = parser.parse_args()
    if args.imports and args.mode != "replay":
        parser.error("--imports is only for replay")
    data = audit(
        json.loads(replay.PLAN.read_bytes()),
        fresh=args.mode == "replay",
        imports=args.imports,
    )
    total = sum(len(row["orderedNames"]) for row in data["results"])
    print(f"Checked F15 through F20, {total} exact names.")


if __name__ == "__main__":
    main()
