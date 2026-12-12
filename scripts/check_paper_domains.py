"""Link each scope note to the current Lean source and original paper map."""

import argparse
import json
import re
from collections import defaultdict
from hashlib import sha256

import check_paper_clause_coverage as coverage
import check_paper_source_updates as updates

ROOT = coverage.ROOT
REVIEW = ROOT / "docs/PAPER_DOMAIN_REVIEW.md"
UPDATES = coverage.RECEIPT.with_name("paper-source-updates.json")
RECEIPT = coverage.RECEIPT.with_name("paper-domain-review.json")
ROW = re.compile(
    r"\| (P\d+a?[.-]\d+) \| ([^|]+) \| "
    r"\[`(\w+)`\]\(\.\./(lean/\w+\.lean)#L([1-9]\d*)\) \|"
)
HEADER = re.compile(r"(?:@\[simp\]\s+)?theorem\s+([\w.]+)\b")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def read_review(text, scope):
    """Check group membership, row count, uniqueness and order within each paper."""
    groups = {f"## {r['paperId']} {r['title']}": r for r in scope["rows"]}
    notes, seen, summaries = {}, set(), set()
    pending = []
    for line in text.splitlines():
        if line.startswith("## P"):
            require(not pending, f"Missing rows before {line}")
            require(line in groups and line not in seen, f"Unexpected heading {line}")
            seen.add(line)
            pending = list(groups[line]["resultBundleIds"])
        elif line.startswith("|") and line not in {
            "| Clause | Scope and limits | Example Lean declaration |",
            "| --- | --- | --- |",
        }:
            match = ROW.fullmatch(line)
            require(match, f"Malformed scope row {line}")
            cid, summary, name, path, number = match.groups()
            require(
                pending and pending.pop(0) == cid and cid not in notes,
                f"Misplaced row {cid}",
            )
            require(
                summary.strip() and summary.strip() not in summaries,
                f"Repeated scope for {cid}",
            )
            summaries.add(summary.strip())
            notes[cid] = (summary.strip(), (name, path, int(number)))
    require(not pending and seen == groups.keys(), "Incomplete paper review")
    return notes


def locate(entry, source, changed):
    """Allow proof edits only for the names covered by the separate replay."""
    name = entry["name"]
    short = name.split(".")[-1]
    block = entry.get("exactDeclarationBlock", entry.get("exactDeclaration")).replace(
        "\r\n", "\n"
    )
    header = HEADER.match(block.lstrip())
    require(header and header[1].split(".")[-1] == short, f"Header differs for {name}")
    if name in changed:
        prefix, marker, _ = block.partition(":= by")
        require(marker and block not in source, f"Stale change record for {name}")
        block = prefix + marker
    require(source.count(block) == 1, f"Missing or ambiguous source for {name}")
    line = source.count("\n", 0, source.index(block)) + 1
    return short, entry["source"], line


def link_clause(clause, anchor, source_for, changed):
    locations = {}
    for entry in clause["exactDeclarations"]:
        path = entry["source"]
        require(re.fullmatch(r"lean/\w+\.lean", path), f"Invalid Lean path {path}")
        locations[entry["name"]] = locate(entry, source_for(path), changed)
    require(anchor in locations.values(), f"Wrong theorem link for {clause['id']}")
    return locations


def check_sources(paths, plan):
    """Match the full dependency closure, even when a theorem's text is unchanged."""
    head = updates.committed_lean_files("HEAD")
    pins = {path: head.get(path) for path in paths}
    require(
        updates.fingerprint(pins) == plan["scopeSourceBlobsSha256"],
        "Lean inputs changed since the paper source comparison",
    )
    for path, expected in updates.git_sources(paths, pins):
        require(
            updates.normalize_lf((ROOT / path).read_bytes()) == expected,
            f"Review working tree edits in {path}",
        )


def check():
    mapped = coverage.check()
    require(
        mapped == json.loads(coverage.RECEIPT.read_bytes()), "Stale clause coverage"
    )
    archive = (ROOT / coverage.SCOPE).read_bytes().replace(b"\r\n", b"\n")
    scope = json.loads(archive)
    update = json.loads(UPDATES.read_bytes())
    plan = update["sourcePlan"]
    require(
        update["passed"] and sha256(archive).hexdigest() == plan["paperMapSha256Lf"],
        "Paper source comparison refers to another map",
    )
    check_sources(scope["sourceSha256"], plan)
    links = plan["declarationLinks"]
    changed = set(links["changedProofTextWithStatementRetained"])
    review = REVIEW.read_text(encoding="utf-8")
    notes = read_review(review, scope)

    files, pins = {}, {}

    def source_for(path):
        if path not in files:
            raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
            files[path] = raw.decode("utf-8")
            pins[path] = sha256(raw).hexdigest()
        return files[path]

    evidence, unique, references = {}, {}, 0
    edition_only = mapped["editionLevelLocators"]
    inherited = defaultdict(list)
    for clause in scope["resultBundles"]:
        cid = clause["id"]
        summary, anchor = notes[cid]
        locations = link_clause(clause, anchor, source_for, changed)
        for name, location in locations.items():
            require(
                unique.setdefault(name, location) == location,
                f"Conflicting locations for {name}",
            )
        references += len(locations)
        if clause["domain"] == clause["law"]:
            inherited[clause["paperId"]].append(cid)
        locator = (
            edition_only.get(cid)
            or clause.get("primaryLocations")
            or clause["primaryLocation"]
        )
        evidence[cid] = {
            "review": summary,
            "anchor": anchor,
            "declarations": locations,
            "locator": locator,
            "locatorLevel": "edition only"
            if cid in edition_only
            else "retained locator",
            "historicalFields": {
                key: clause[key]
                for key in ("claim", "domain", "law", "costUnits", "boundary")
            },
        }
    require(evidence.keys() == notes.keys(), "Review differs from clause inventory")
    require(changed <= unique.keys(), "Unknown replayed declarations")
    counts = {
        "mappedSources": len(files),
        "mappedNames": len(unique),
        "declarationReferences": references,
    }
    require(
        all(v == links[k] for k, v in counts.items()), "Paper source totals changed"
    )
    result = {
        "passed": True,
        "scope": "Editorial notes and statement links for the registered groups only.",
        "paperCount": len(scope["rows"]),
        "clauseCount": len(notes),
        "closureFiles": len(scope["sourceSha256"]),
        **counts,
        "changedProofBodiesWithRetainedStatement": sorted(changed),
        "identicalDomainAndLawFields": sum(map(len, inherited.values())),
        "genericCostFields": mapped["normalizedCostScopeBundles"],
        "editionLevelOnly": sorted(edition_only),
        "retainedLocators": mapped["bundlesWithRetainedPrimaryLocator"],
        "sha256": {
            "historicalMapLf": plan["paperMapSha256Lf"],
            "sourceComparisonPlan": digest(plan),
            "reviewLf": sha256(review.encode()).hexdigest(),
            "citedSourcesLf": digest(pins),
            "reviewToDeclarations": digest(evidence),
        },
        "newLeanReplay": False,
        "editorialInterpretationsMechanicallyProved": False,
        "primaryAttributionsVerifiedByThisCheck": False,
        "completeF22": False,
    }
    return result, evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "record", "show"))
    parser.add_argument("clause", nargs="?")
    args = parser.parse_args()
    if (args.mode == "show") != bool(args.clause):
        parser.error("Provide a clause ID only with show")
    result, evidence = check()
    if args.mode == "record":
        RECEIPT.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        require(
            result == json.loads(RECEIPT.read_bytes()), "Review or source pins changed"
        )
    if args.mode == "show":
        if args.clause not in evidence:
            parser.error(f"Unknown clause {args.clause}")
        print(json.dumps(evidence[args.clause], indent=2))
    else:
        print(
            f"Checked {result['clauseCount']} clauses and "
            f"{result['declarationReferences']} links."
        )


if __name__ == "__main__":
    main()
