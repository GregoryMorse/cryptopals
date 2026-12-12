"""Verify the supported curve claims against the committed source snapshot."""

import argparse
import json
import tomllib
from collections import defaultdict
from functools import cache
from hashlib import sha256
from math import prod

import check_curve_edge_orders as edge_orders
from check_paper_source_updates import (
    ALLOWED_AXIOMS,
    BENCH,
    MIXED,
    fingerprint,
    git,
    git_sources,
    normalize_lf,
    relative,
    require,
    restore_checkout,
)

RECEIPT = BENCH / "curve-scope-snapshot.json"
LAYOUTS = BENCH / "curve-host-checkout-lines.json"
COST = (
    "schoof-complexity-source-checkpoint",
    "sea-complexity-source-checkpoint",
    "curve-arithmetic-model-source-checkpoint",
)
JOINT = "curve-counter-complexity-source-checkpoint"
PAIRED = {
    "curve-counter-paired-original-complexity-proofs": (
        "42cefc2981691f25bf3b939540a07e044a16af72"
    ),
    "curve-entry-paired-complexity-family-proofs": (
        "31de46da3b5904b57254adc2bf1e8fe2b481f930"
    ),
}
PROOFS = (
    *PAIRED,
    edge_orders.PROOF.stem,
    "curve-native-matching-counter59-proofs",
    "sea-cumulative-matching59-proofs",
    "curve-paired-admission59-proofs",
)
HOSTS = (
    "schoof-host-routes",
    edge_orders.REPORT.stem,
    "sea-host-routes",
    "sea-certified-default-edge-check",
    "sea-entry-arithmetic-routes",
)


PRE_QUERY_COMMIT = "d7c68c97f0afa3bf2eece3233182eebab6c7094d"
PROGRAM_AUDITS = {
    "SEAAtkinWholeProgram": ("compute", "budget"),
    "SEAElkiesScanProgram": ("execute", "reference", "budget", "post"),
}


def check_program_audits():
    """Require the exact historical imports and the specified added queries."""
    history = {}
    for module, names in PROGRAM_AUDITS.items():
        path = f"lean/Audit{module}.lean"
        old = normalize_lf(git("show", PRE_QUERY_COMMIT + ":" + path))
        require(old == f"import {module}\n".encode(), f"Unexpected old audit {path}")
        extra = "".join(f"#print axioms Cryptopals.{module}.{n}\n" for n in names)
        current = normalize_lf(git("show", "HEAD:" + path))
        require(current == old + b"\n" + extra.encode(), f"Unexpected edit to {path}")
        history[path] = old
    return history


HISTORICAL_PARSER = "c325277ad6b95a9d952b8d73157bacff4a2b0439"
PARSER = "scripts/check_proofs.py"


QUERY_BASELINE = "ea8c7ba096daaa70102529510dde408cb5e87bc2"


def compare_query_replays(baseline, replay):
    """Pin query identities and their exact axiom lists across checker upgrades."""
    require(
        replay["replayOfSha256LF"] == sha256(baseline).hexdigest(),
        "Unknown baseline for the SEA query replay",
    )
    old = json.loads(baseline)
    require(
        old["passed"]
        and old["toolchain"] == replay["toolchain"] == "Lean 4.35.0-rc3"
        and old["leanCapMiB"] == replay["leanCapMiB"] == 2048
        and old["generatedQuerySource"] == replay["generatedQuerySource"]
        and old["queries"].keys() == replay["queries"].keys(),
        "Changed SEA query inventory or toolchain",
    )
    previous = old["sourceSha256LF"].copy()
    previous["scripts/check_proof_coverage.py"] = replay["sourceSha256LF"][
        "scripts/check_proof_coverage.py"
    ]
    require(previous == replay["sourceSha256LF"], "Changed SEA replay inputs")
    for group, earlier in old["queries"].items():
        current = replay["queries"][group]
        require(
            earlier["sourceSha256LF"] == current["sourceSha256LF"]
            and list(earlier["axioms"].items()) == list(current["axioms"].items()),
            f"Different SEA query or axiom list for {group}",
        )


def verify_capacity_refresh(archived, current):
    """Preserve the proof, timings and host transcript across harness revisions."""
    pins = dict(archived["hostSourceSha256LF"])
    for path in (PARSER, "scripts/check_lean_components.py"):
        require(path in pins, f"Missing historical pin for {path}")
        pins[path] = sha256(normalize_lf(git("show", "HEAD:" + path))).hexdigest()
    require(
        archived | {"hostSourceSha256LF": pins} == current,
        "Capacity replay changed beyond the two reviewed harness inputs",
    )


def verify_query_replay(pins):
    path = BENCH / "sea-axiom-query-coverage.json"
    raw = normalize_lf(path.read_bytes())
    require(
        raw == normalize_lf(git("show", "HEAD:" + relative(path))),
        "Changed query replay receipt",
    )
    data = json.loads(raw)
    require(
        data["passed"] and data["priorCommit"] == PRE_QUERY_COMMIT,
        "Unverified SEA queries",
    )
    baseline = normalize_lf(git("show", QUERY_BASELINE + ":" + relative(path)))
    compare_query_replays(baseline, data)
    before = normalize_lf(git("show", HISTORICAL_PARSER + ":" + PARSER))
    capacity = BENCH / "sea-cumulative-matching59-proofs.json"
    archived = normalize_lf(git("show", QUERY_BASELINE + ":" + relative(capacity)))
    previous = json.loads(archived)
    require(
        previous["hostSourceSha256LF"][PARSER] == sha256(before).hexdigest()
        and pins[PARSER] == {data["sourceSha256LF"][PARSER]},
        "Unexpected historical or current verification script",
    )
    verify_capacity_refresh(previous, json.loads(capacity.read_bytes()))
    for source, expected in data["sourceSha256LF"].items():
        actual = normalize_lf(git("show", "HEAD:" + source))
        require(
            sha256(actual).hexdigest() == expected, f"Changed query source {source}"
        )
    for module, names in PROGRAM_AUDITS.items():
        key = "Audit" + module
        r = data["queries"][key]
        current = normalize_lf(git("show", f"HEAD:lean/{key}.lean"))
        require(
            sha256(current).hexdigest() == r["sourceSha256LF"]
            and list(r["axioms"]) == [f"Cryptopals.{module}.{n}" for n in names],
            f"Wrong query list for {module}",
        )
    prime = data["queries"]["WitnessPrime"]
    generated = data["generatedQuerySource"]
    names = [
        s.removeprefix("#print axioms ")
        for s in generated.splitlines()
        if s.startswith("#print axioms ")
    ]
    require(
        sha256(generated.encode()).hexdigest() == prime["sourceSha256LF"]
        and names == list(prime["axioms"])
        and len(names) == 6
        and names[-1] == names[-2] + "'",
        "Missing primed declaration",
    )
    require(
        all(
            row["fresh"]["exitCode"] == 0
            and all(set(used) <= ALLOWED_AXIOMS for used in row["axioms"].values())
            for row in data["queries"].values()
        ),
        "Bad SEA query evidence",
    )
    return {
        "queryReplaySha256Lf": sha256(raw).hexdigest(),
        "priorQueryCommit": QUERY_BASELINE,
        "priorCapacityReceiptSha256Lf": sha256(archived).hexdigest(),
        "priorQuerySha256Lf": data["replayOfSha256LF"],
        "priorParserCommit": HISTORICAL_PARSER,
        "previousParserSha256Lf": sha256(before).hexdigest(),
        "updatedParserSha256Lf": data["sourceSha256LF"][PARSER],
        "updatedSharedPatternSha256Lf": data["sourceSha256LF"][
            "scripts/check_proof_coverage.py"
        ],
        "newDefinitionQueries": sum(map(len, PROGRAM_AUDITS.values())),
        "verifiedSourceArrayNames": len(names),
    }


def source_tree():
    rows = git(
        "ls-tree",
        "-rz",
        "HEAD",
        "--",
        "lean",
        "CSharp",
        "Python",
        "scripts",
        "tests",
        "docs/benchmarks",
    )
    tree = {}
    for entry in rows.split(b"\0"):
        if entry:
            metadata, path = entry.split(b"\t", 1)
            tree[path.decode("utf-8")] = metadata.split()[-1].decode("ascii")
    return tree


def check_lake(old_ref, expected, config):
    raw = normalize_lf(git("show", old_ref + ":lean/lakefile.toml"))
    require(
        expected
        in {sha256(raw).hexdigest(), sha256(raw.replace(b"\n", b"\r\n")).hexdigest()},
        f"Unknown historical build configuration in {old_ref}",
    )
    old = tomllib.loads(raw.decode("utf-8"))
    registered = {lib["name"]: lib for lib in config["lean_lib"]}
    require(
        all(registered.get(lib["name"]) == lib for lib in old.pop("lean_lib")),
        "An original library changed",
    )
    require(
        set(old.pop("defaultTargets")) <= set(config["defaultTargets"]),
        "Lost original roots",
    )
    require(
        old
        == {k: v for k, v in config.items() if k not in ("lean_lib", "defaultTargets")},
        "Changed Lake settings",
    )


@cache
def enumerate_order(p, a, b):
    require(5 <= p <= 8089, "Enumeration outside the reviewed small fields")
    squares = [0] * p
    for y in range(p):
        squares[y * y % p] += 1
    return 1 + sum(squares[(x**3 + a * x + b) % p] for x in range(p))


def check_order_comparison(record, equations):
    """Validate the recorded host schedule and its link to the Lean statements."""
    jobs = list(edge_orders.cases(equations))
    transcripts = record["pairedTranscriptSha256"]
    require(
        record["passed"]
        and record["sourceSha256LF"] == edge_orders.pins()
        and record["proofSha256Lf"] == edge_orders.source_digest(edge_orders.PROOF),
        "Changed curve edge proof or host inputs",
    )
    require(
        record["casesSha256"] == edge_orders.digest([job.request() for job in jobs])
        and record["casesPerHost"] == len(jobs) == len(transcripts)
        and record["schoofPerHost"] == sum(job.route != "sea" for job in jobs)
        and record["seaPerHost"] == sum(job.route == "sea" for job in jobs)
        and record["certifiedSeaRechecksPerHost"] == sum(job.certified for job in jobs)
        and all(len(h) == 64 and len(bytes.fromhex(h)) == 32 for h in transcripts),
        "Incomplete paired comparison with Lean edge orders",
    )
    return {
        "provedCurves": len(equations),
        "casesPerHost": len(jobs),
        "pairedReportsSha256": edge_orders.digest(transcripts),
        "cardinalities": [
            dict(field=p, a=a, b=b, order=n, trace=p + 1 - n, theorem=name)
            for (p, a, b), (n, name) in sorted(equations.items())
        ],
    }


def check_edges(receipts):
    classical = receipts["schoof-host-routes"]["cases"]
    sea = receipts["sea-host-routes"]["cases"]
    equations = edge_orders.certified_orders()
    comparison = check_order_comparison(receipts[edge_orders.REPORT.stem], equations)
    counted = set()
    require(len(classical) == 5 and len(sea) == 18, "Missing curve cases")
    for row in classical:
        p, a, b = (int(row[k]) for k in ("field", "a", "b"))
        order = enumerate_order(p, a, b)
        require(
            order == equations[p, a, b][0],
            "Classical enumeration differs from Lean",
        )
        counted.add((p, a, b))
        require(int(row["expectedOrder"]) == order, "Classical fixture order changed")
        for mode in ("default", "odd"):
            for language in ("python", "csharp"):
                result = row[language][mode]
                require(
                    int(result["order"]) == order
                    and int(result["trace"]) == p + 1 - order,
                    "Classical result differs from enumeration",
                )
                for residue in result["residues"]:
                    require(
                        (p + 1 - order) % int(residue["ell"]) == int(residue["value"]),
                        "Classical trace residue differs",
                    )
            require(
                row["python"][mode]["residues"] == row["csharp"][mode]["residues"],
                "Classical residue transcripts differ",
            )
    suites = defaultdict(set)
    for row in sea:
        case, result = row["case"], row["result"]
        p, a, b = (int(case[k]) for k in ("p", "a", "b"))
        suites[p, a, b, case.get("budget")].add(case["integer"])
        require(
            (p, a, b) == tuple(result[k] for k in ("field", "a", "b")),
            "Wrong SEA input",
        )
        trace, order = result["trace"], result["order"]
        require(
            (p, a, b) in equations and order == equations[p, a, b][0],
            "SEA order differs from Lean",
        )
        require(
            trace == p + 1 - order and trace**2 <= 4 * p,
            "Inconsistent SEA order or trace",
        )
        if p <= 8089:
            require(
                order == enumerate_order(p, a, b), "SEA result differs from enumeration"
            )
            counted.add((p, a, b))
        observations = result["observations"]
        require(
            prod(o["ell"] for o in observations) == result["modulus"], "Wrong modulus"
        )
        require(
            all(trace % o["ell"] in o["candidates"] for o in observations),
            "A recorded SEA candidate set excludes the trace",
        )
        limit = case.get("budget", p.bit_length() ** 2)
        require(
            0 <= result["point_attempts"] <= min(p, p.bit_length()),
            "Invalid point count",
        )
        require(
            0 <= result["matching_work"] <= 64 * result["point_attempts"] * limit,
            "Invalid cumulative work",
        )
        if limit == 0:
            require(result["point_attempts"] == 0, "Point attempted with zero budget")
    require(
        len(suites) == 9 and all(flags == {False, True} for flags in suites.values()),
        "Missing a relation layout",
    )
    require(
        {(p, a, b) for p, a, b, _ in suites} == equations.keys(),
        "Missing a proved curve in the SEA comparison",
    )
    require(any(key[3] == 0 for key in suites), "Missing zero-budget case")
    return {
        "classicalCurves": len(classical),
        "seaCasesPerHost": len(sea),
        "uniqueCurvesRecounted": len(counted),
        "independentOrders": comparison,
        "entryScreenCasesPerHost": receipts["sea-entry-arithmetic-routes"][
            "casesPerHost"
        ],
        "streamDecisionsPerHost": receipts[PROOFS[-1]]["nativeResult"][
            "decisionsPerHost"
        ],
        "repeatedMatchingCases": receipts[PROOFS[-2]]["nativeResult"],
    }


def snapshot():
    tree = source_tree()
    inputs, proofs, records, pins = {}, set(), {}, defaultdict(set)
    config = normalize_lf(git("show", "HEAD:lean/lakefile.toml"))
    lake = tomllib.loads(config.decode("utf-8"))
    for stem in (*COST, JOINT, *PROOFS, *HOSTS):
        path = BENCH / (stem + ".json")
        raw = normalize_lf(path.read_bytes())
        require(
            normalize_lf(git("show", "HEAD:" + relative(path))) == raw,
            f"Uncommitted {stem}",
        )
        inputs[relative(path)] = sha256(raw).hexdigest()
        record = records[stem] = json.loads(raw)
        require(record["passed"], f"Incomplete evidence: {stem}")
        names = record.get("theoremNames", record.get("theorems", []))
        if stem in COST:
            require(
                set(names) == record["axiomDependencies"].keys()
                and all(
                    set(deps) <= ALLOWED_AXIOMS
                    for deps in record["axiomDependencies"].values()
                ),
                f"Missing dependencies: {stem}",
            )
            require(
                record["exactNameAxiomQuery"]["exitCode"] == 0, f"Failed query: {stem}"
            )
        if stem in PROOFS:
            require(
                names
                and record["exactNameAxiomAuditPassed"]
                and set(record["allowedAxioms"]) == ALLOWED_AXIOMS,
                f"Audit failed: {stem}",
            )
        if stem == JOINT:
            require(
                record["completeF23T1"] and set(names) <= proofs,
                "Unbacked cost endpoint",
            )
            require(
                not record["paperMap"][
                    "originalPaperExponentsClaimedForImplementation"
                ],
                "Unverified exponent",
            )
        proofs.update(names)
        for key in (
            "sourceSha256",
            "prerequisiteSourceSha256",
            "sourceGitBlobSha256",
            "sourceSha256LF",
            "hostSourceSha256LF",
            "inputSha256",
        ):
            for file, digest in record.get(key, {}).items():
                if file == "lean/lakefile.toml":
                    check_lake(PAIRED[stem], digest, lake)
                else:
                    pins[file].add(digest)

    program_history = check_program_audits()
    parser_check = verify_query_replay(pins)
    layouts = json.loads(MIXED.read_bytes()) | json.loads(LAYOUTS.read_bytes())
    require(pins.keys() <= tree.keys(), "Uncommitted curve input")
    for path, lf in git_sources(sorted(pins), tree):
        if path in program_history:
            # check_program_audits verified every added byte against HEAD.
            lf = program_history[path]
        options = [lf, lf.replace(b"\n", b"\r\n")]
        if path in layouts:
            options.append(restore_checkout(lf, layouts[path]))
        require(
            pins[path] <= {sha256(raw).hexdigest() for raw in options},
            f"Changed input {path}",
        )
    forecast = json.loads((BENCH / "tracked-lean-build-forecast.json").read_bytes())
    require(
        forecast["configurationSha256Lf"]["lean/lakefile.toml"]
        == sha256(config).hexdigest(),
        "Recompute the build inventory",
    )
    return {
        "scope": (
            "Committed curve-source comparison, original cost and "
            "admission evidence, and native edge checks."
        ),
        "passed": True,
        "inputsSha256Lf": inputs,
        "parserCheck": parser_check,
        "programAudits": {
            "priorCommit": PRE_QUERY_COMMIT,
            "priorImportOnlySha256Lf": {
                p: sha256(raw).hexdigest() for p, raw in program_history.items()
            },
            "currentGitBlobs": {p: tree[p] for p in program_history},
            "addedQueries": {k: list(v) for k, v in PROGRAM_AUDITS.items()},
            "historicalPinsWithQueryOnlyChanges": sorted(
                pins.keys() & program_history.keys()
            ),
        },
        "sourceBlobsSha256": fingerprint({file: tree[file] for file in pins}),
        "distinctPinnedFiles": len(pins),
        "leanFiles": sum(p.endswith(".lean") for p in pins),
        "configurationSha256Lf": sha256(config).hexdigest(),
        "olderConfigurationsCheckedForCompatibleExtension": PAIRED,
        "distinctRecordedProofNames": len(proofs),
        "namesSha256": fingerprint(sorted(proofs)),
        "paperScope": records[JOINT]["paperMap"],
        "edgeChecks": check_edges(records),
        "buildClosure": forecast["focusedClosures"]["59-paired-and-capacity"],
        "edgeClosure": forecast["focusedClosures"]["59-edge-orders"],
        "limits": [
            (
                "The original curves must be valid over genuine prime "
                "fields in the represented width domain."
            ),
            (
                "The strong simultaneous failure law assumes one shared "
                "uniform source for each fixed field."
            ),
            (
                "The host edge checks support an algorithmic mapping. OS "
                "entropy and runtime semantics are unproved."
            ),
            (
                "The original paper exponents and the costs of these "
                "implementations have different scopes."
            ),
            "The final accepted inventory and combined Lean build are outstanding.",
        ],
        "completeF23": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "record"))
    args = parser.parse_args()
    checked = snapshot()
    if args.mode == "record":
        RECEIPT.write_text(
            json.dumps(checked, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        require(
            json.loads(RECEIPT.read_bytes()) == checked,
            "Snapshot or accounting changed",
        )
    print(
        f"{checked['distinctPinnedFiles']} files, "
        f"{checked['distinctRecordedProofNames']} proof names"
    )


if __name__ == "__main__":
    main()
