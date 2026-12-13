"""Join the scoped mathematical verdicts to the checked Lean query schedule."""

import argparse
import json
from collections import defaultdict
from functools import cache
from hashlib import sha256

import check_live_closure_ledger as ledger
import check_ordered_results as ordered
import check_paper_source_updates as papers
import forecast_tracked_lean as build
import replay_tracked_lean as replay

ROOT, BENCH, check = build.ROOT, build.BENCH, build.check
TARGET = BENCH / "scoped-challenge-inventory.json"
HISTORY = "545132922b5cb85ae9bc817d9cd32b0721487989"
EXTRA = "lean/Rsa39FirstPrimeLaw.lean"
ARITHMETIC_LIMITS = {
    "lean/SignatureWindowEntry.lean": (
        b"set_option maxRecDepth 10000\n",
        b"set_option exponentiation.threshold 1024\n",
    ),
    "lean/SignatureBytesEntry.lean": (
        b"set_option autoImplicit false\n",
        b"set_option maxRecDepth 10000\nset_option exponentiation.threshold 1024\n",
    ),
}
MATH = "challenge-mathematics-1-66"
PROB = "mathematical-probability-ledger"
EXTRA42 = "docs/benchmarks/challenge-set6-signature-entry-math-proofs.json"


def lf(path):
    return build.normalize_lf(path.read_bytes())


def identity(raw, digest, layout=None):
    """Match the original bytes regardless of checkout newline conversion."""
    if layout is not None:
        candidates = [papers.restore_checkout(raw, layout)]
    else:
        candidates = [raw, raw.replace(b"\n", b"\r\n")]
    return any(sha256(data).hexdigest() == digest for data in candidates)


def check_addition(previous, current):
    marker = b"def goodValues ("
    start = b"theorem outputEvent_selects ("
    check(previous.count(marker) == current.count(marker) == 1, "Missing anchor")
    check(current.count(start) == 1, "Expected the additional selection lemma")
    before, _, after = current.partition(start)
    added, _, tail = after.partition(marker)
    check(
        before + marker + tail == previous and b"\n\n" not in added.rstrip(),
        "An earlier declaration differs in the first-prime file",
    )
    return sha256(start + added).hexdigest()


def original_arithmetic_source(path, raw):
    """Only permit the registered local elaboration limits at the original anchor."""
    anchor, limits = ARITHMETIC_LIMITS[path]
    check(raw.count(anchor + limits) == 1, f"Changed arithmetic options in {path}")
    return raw.replace(anchor + limits, anchor, 1)


def check_sources(math, probability, plan):
    layouts = ordered.load("paper-checkout-lines") | ordered.load(
        "challenge-checkout-lines"
    )
    lean = math["sourceSha256"]
    native = math["nativeRouteSourceSha256"]
    check(
        lean == probability["sourceSha256"]
        and native == probability["nativeRouteSourceSha256"]
        and not lean.keys() & native.keys(),
        "Two historical tables refer to different inputs",
    )
    current = {}
    old = build.normalize_lf(build.git("show", HISTORY + ":" + EXTRA))
    for path, digest in (lean | native).items():
        raw = lf(ROOT / path)
        current[path] = sha256(raw).hexdigest()
        if path in lean:
            check(
                plan["sourcePins"][path]["sha256Lf"] == current[path],
                f"Different tracked Lean input {path}",
            )
        recorded = old if path == EXTRA else raw
        if path in ARITHMETIC_LIMITS:
            recorded = original_arithmetic_source(path, raw)
        check(identity(recorded, digest, layouts.get(path)), f"Changed input {path}")
    check(ARITHMETIC_LIMITS.keys() <= lean.keys(), "Missing arithmetic sources")
    check(EXTRA in lean, "Missing first-prime file")
    addition = check_addition(old, lf(ROOT / EXTRA))
    check(
        "Cryptopals.Rsa39FirstPrimeLaw.outputEvent_selects" in scheduled(plan),
        "The additional selection lemma has no query",
    )
    return {
        "leanInputs": len(lean),
        "hostSourcePins": len(native),
        "mixedLineEndings": len(layouts.keys() & current.keys()),
        "currentSha256Lf": build.fingerprint(current),
        "additionalLemma": {"source": EXTRA, "before": HISTORY, "sha256Lf": addition},
        "arithmeticOptionsOnly": {
            path: {
                "archivedSha256": lean[path],
                "currentSha256Lf": current[path],
                "added": limits.decode().splitlines(),
            }
            for path, (_, limits) in ARITHMETIC_LIMITS.items()
        },
    }


def scheduled(plan):
    queries = plan["queries"]
    jobs = defaultdict(list)
    for module, names in queries["static"].items():
        for name in names:
            jobs[name].append(module)
    for index, batch in enumerate(queries["generated"]):
        for name in batch["names"]:
            jobs[name].append(f"generated/{index}")
    return dict(jobs)


def check_budget(row):
    bound = row["wholeFailureBound"]
    n, d = bound["numerator"], bound["denominator"]
    check(
        type(n) is int and type(d) is int and d > 0 and 0 <= n * 2**128 <= d,
        f"Invalid bound for {row['challenge']}",
    )
    check(
        row["boundCoversWrongAndAbsentOutputs"] is True
        and row["nativeRuntimeOrPhysicalFailureProbabilityClaimed"] is False,
        "Wrong event or unsupported physical claim",
    )
    return bound


@cache
def proof(path, digest):
    raw = lf(ROOT / path)
    check(identity(raw, digest), f"Proof receipt changed: {path}")
    evidence = json.loads(raw)
    check(evidence["passed"], f"Failed proof receipt: {path}")
    return evidence


def historical_rows(math, probability):
    prefixes = math["prefixReceiptSha256"]
    check(prefixes == probability["prefixReceiptSha256"], "Prefix sources differ")
    for path, digest in prefixes.items():
        check(identity(lf(ROOT / path), digest), f"Prefix changed: {path}")
    ids = list(range(1, 47)) + list(range(49, 60))
    check(
        [row["challenge"] for row in math["rows"]] == ids
        and math["acceptedChallengeIds"] == probability["acceptedChallengeIds"] == ids,
        "Historical rows missing or out of order",
    )
    hashes = {r["proofReceipt"]: r["proofReceiptSha256"] for r in math["rows"]}
    rows = {}
    for result, event in zip(math["rows"], probability["rows"], strict=True):
        number = result["challenge"]
        fields = (
            "challenge",
            "proofReceipt",
            "proofReceiptSha256",
            "domain",
            "wholeBadEvent",
        )
        check(
            all(result[k] == event[k] for k in fields)
            and result["mathematicalDispositionAccepted"]
            and not result["completeWholeChallengeGoal"]
            and result["nativeReferenceReleaseCheckOpen"]
            and result["emptyWholeBadEventTheorem"] == event["emptyEventTheorem"],
            f"Claim and event differ for {number}",
        )
        names = result["exactTheoremNames"]
        bound = check_budget(event)
        if bound["numerator"] == 0:
            check(event["emptyEventTheorem"] in names, "Missing empty-event theorem")
        sources = [result["proofReceipt"]]
        if number == 42:
            sources.append(EXTRA42)
        deps = {}
        for name in names:
            matches = []
            for path in sources:
                evidence = proof(path, hashes[path])
                if name in evidence["theoremNames"]:
                    matches.append(evidence["axiomDependencies"][name])
            check(len(matches) == 1, f"Missing or ambiguous exact evidence for {name}")
            deps[name] = matches[0]
        rows[number] = {
            "evidence": sources,
            "names": names,
            "axioms": deps,
            "bound": bound,
            "rowPairSha256": build.fingerprint([result, event]),
        }
    return rows


# These are scoped readings of specific proved statements. A different endpoint
# needs a fresh review even if the theorem count stays the same.
LATE_CONCLUSIONS = {
    "TwistWholeMath60.uniform_whole_math_result": (1, 2**128, "finite probability"),
    "ConcreteChallenge61ResultReceipt.fixed_result_failure_and_caps": (
        0,
        1,
        "fixed bad set has cardinality zero",
    ),
    "ConcreteChallenge62WholeMath.fixed_failure_zero": (0, 1, "fixed probability"),
    "GCM63WholeRunWork63.aes_chosen_forgery_accepted_with_whole_run_charge": (
        0,
        1,
        "deterministic success on admitted inputs",
    ),
    "GCM64CertifiedByteResult64.checked_selector_bad_event_empty": (
        0,
        1,
        "empty modeled bad event",
    ),
    "GCM65SourceObservation65.source_bad_events_empty": (
        0,
        1,
        "two empty modeled bad events",
    ),
}


def conclusion(number, names):
    key = list(LATE_CONCLUSIONS)[number - 60]
    endpoint = "Cryptopals." + key
    check(endpoint in names, f"Missing reviewed endpoint for {number}")
    numerator, denominator, form = LATE_CONCLUSIONS[key]
    return endpoint, form, {"numerator": numerator, "denominator": denominator}


def add_remaining(rows, plan, live):
    late = ordered.audit(plan)
    check(
        [x["challenge"] for x in late["results"]] == list(range(60, 66)), "Late order"
    )
    for result in late["results"]:
        number = result["challenge"]
        endpoint, form, bound = conclusion(number, result["orderedNames"])
        rows[number] = {
            "round": result["round"],
            "evidence": [build.relative(ordered.RECEIPT)],
            "names": result["orderedNames"],
            "axioms": result["execution"]["axioms"],
            "boundary": result["boundary"],
            "endpoint": endpoint,
            "conclusion": form,
            "bound": bound,
        }
    ledger.check_scoped_result56(live)
    path = ROOT / live["conditionalResult66"]["receipt"]
    ledger.check_scoped_result66(path)
    scoped = json.loads(path.read_bytes())
    proof66 = json.loads((ROOT / scoped["combinedScopedReplay"]).read_bytes())
    names = [scoped["wholeResultTheorem"], scoped["hostContractTheorem"]]
    rows[66] = {
        "round": "F21",
        "evidence": [build.relative(path), scoped["combinedScopedReplay"]],
        "names": names,
        "axioms": {n: proof66["axiomDependencies"][n] for n in names},
        "boundary": scoped["claim"],
        "bound": {"numerator": 1, "denominator": 2**128},
    }


def bind_declarations(rows, plan, forecast):
    declarations = plan.get("declarations", {})
    check(
        build.fingerprint(declarations) == forecast["scanner"]["declarationsSha256"],
        "Missing or stale declaration map. Run the forecast with --emit-plan.",
    )
    paths = {}
    for number, row in rows.items():
        sources = {}
        for name in row["names"]:
            check(name in declarations, f"Unresolved theorem in row {number}: {name}")
            module = declarations[name]
            path = build.module_file(module)
            paths[module] = path
            sources[name] = {
                "file": path,
                "sha256Lf": plan["sourcePins"][path]["sha256Lf"],
            }
        row["declarations"] = sources
    replay.check_pins(paths, plan["sourcePins"])
    return len(paths)


def bind(rows, jobs, live):
    """Treat a query schedule as a plan, never as evidence of a successful run."""
    check(
        set(rows) == set(live["acceptedChallengeIds"])
        and set(range(1, 67)) - set(rows) == set(live["openChallengeIds"]) == {47, 48},
        "Live and registered dispositions differ",
    )
    distinct, inventory = {}, []
    for number in range(1, 67):
        if number not in rows:
            inventory.append({"challenge": number, "status": "open"})
            continue
        row = rows[number]
        names = row["names"]
        check(
            names
            and set(names) == row["axioms"].keys()
            and len(set(names)) == len(names),
            f"Missing or repeated proof names for {number}",
        )
        for name in names:
            axioms = set(row["axioms"][name])
            check(jobs.get(name), f"No scheduled query for {name}")
            check(
                axioms <= replay.ALLOWED_AXIOMS
                and distinct.setdefault(name, axioms) == axioms,
                f"Unapproved or inconsistent axioms for {name}",
            )
        row["schedule"] = {name: jobs[name] for name in names}
        inventory.append(
            {
                "challenge": number,
                "status": "scoped",
                "references": len(names),
                "registeredBound": row["bound"],
                "evidence": row["evidence"],
                "claimsAndQueriesSha256": build.fingerprint(row),
            }
        )
    return inventory, len(distinct)


def axiom_groups(rows):
    """Provide one dependency list per distinct result for the full replay."""
    seen = {}
    groups = defaultdict(list)
    for row in rows.values():
        for name, deps in row["axioms"].items():
            key = tuple(sorted(set(deps)))
            check(len(key) == len(deps), f"Duplicate dependency for {name}")
            check(
                seen.setdefault(name, key) == key,
                f"Conflicting dependencies for {name}",
            )
    for name in sorted(seen):
        groups[seen[name]].append(name)
    return [{"axioms": list(key), "names": groups[key]} for key in sorted(groups)]


def check_all():
    live = json.loads(ledger.LEDGER.read_bytes())
    plan = json.loads(replay.PLAN.read_bytes())
    forecast = json.loads(build.TARGET.read_bytes())
    replay.checked_scope(plan, forecast, "all")
    math, probability = ordered.load(MATH), ordered.load(PROB)
    rows = historical_rows(math, probability)
    source = check_sources(math, probability, plan)
    add_remaining(rows, plan, live)
    modules = bind_declarations(rows, plan, forecast)
    inventory, count = bind(rows, scheduled(plan), live)
    files = [
        BENCH / (stem + ".json")
        for stem in [
            MATH,
            PROB,
            "challenge-checkout-lines",
            "paper-checkout-lines",
            "ordered-results-60-65",
            "challenge66-scoped-result",
        ]
    ]
    return {
        "passed": True,
        "scope": (
            "Current scoped rows and planned names. "
            "Prebuilt inputs and source premises remain explicit."
        ),
        "toolchain": plan["toolchain"],
        "queryScheduleSha256": forecast["scanner"]["queryScheduleSha256"],
        "archiveSha256Lf": {
            build.relative(p): sha256(lf(p)).hexdigest() for p in files
        },
        "historicalSources": source,
        "scoped": len(rows),
        "open": live["openChallengeIds"],
        "references": sum(len(r["names"]) for r in rows.values()),
        "distinctNames": count,
        "declarationModules": modules,
        "orderedRows": inventory,
        "axiomGroups": axiom_groups(rows),
        "freshCombinedBuild": False,
        "nativeReleaseChecked": False,
        "completeF24": False,
    }, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "record", "show"))
    parser.add_argument("challenge", type=int, nargs="?")
    args = parser.parse_args()
    if (args.mode == "show") != (args.challenge is not None):
        parser.error("Provide a challenge number only with show")
    report, rows = check_all()
    if args.mode == "record":
        TARGET.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        check(report == json.loads(TARGET.read_bytes()), "Claim inventory changed")
    if args.mode == "show":
        n = args.challenge
        if n not in range(1, 67):
            parser.error("Expected a challenge number from 1 through 66")
        row = {
            "challenge": n,
            "status": "scoped" if n in rows else "open",
            **rows.get(n, {}),
        }
        if "rowPairSha256" in row:
            for field in [MATH, PROB]:
                row[field] = next(
                    r for r in ordered.load(field)["rows"] if r["challenge"] == n
                )
        print(json.dumps(row, indent=2))
    else:
        print(
            f"{report['scoped']} scoped rows, {report['distinctNames']} distinct names."
        )


if __name__ == "__main__":
    main()
