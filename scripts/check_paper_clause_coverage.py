"""Check the exact local proof map for all registered mathematical paper clauses."""

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCOPE = "docs/benchmarks/paper-scope-all-43.json"
CONSTRUCTIONS = "docs/benchmarks/paper-scope-p16-p18.json"
RECEIPT = ROOT / "docs/benchmarks/paper-clause-coverage.json"
STANDARD_AXIOMS = {"Classical.choice", "Quot.sound", "propext"}
NORMALIZED_COST_SCOPES = {
    "The exact accepted theorem/source model and probability/domain review; "
    "no additional paper average or native runtime claim.",
    "Use only the exact count/weight/work units in the selected checked declarations. "
    "No additional runtime, asymptotic or paper-average cost theorem is asserted "
    "by normalization.",
}


def check():
    if not __debug__:
        raise RuntimeError("The paper map checker requires Python assertions")
    inputs = {}

    def read(path):
        raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        inputs[path] = sha256(raw).hexdigest()
        return json.loads(raw)

    scope = read(SCOPE)
    constructions = read(CONSTRUCTIONS)
    assert scope["passed"] and scope["allRequiredPaperSubsetsAccepted"]
    assert scope["allActualDomainsLawsCostAndErrataBoundariesRetained"]
    assert not scope["wholeOriginalPapersOrSecurityReductionsClaimed"]
    assert not scope["allPaperProbabilityLawsUnconditional"]
    assert not scope["allHostRecoveryBudgetsDischarged"]
    assert constructions["passed"] and constructions["fullP16P18ConstructionAcceptance"]

    editions = {
        edition["paperId"]: edition for edition in constructions["primaryVersions"]
    }
    source_digests = scope["sourceSha256"]
    proof_receipts = scope["sourceNameProvenance"]
    accepted_axioms = scope["axiomDependencies"]
    proof_names = set()
    clauses_by_paper = defaultdict(list)
    counts = Counter()
    edition_locators = {}
    seen = set()
    for clause in scope["resultBundles"]:
        cid, pid = clause["id"], clause["paperId"]
        assert cid not in seen and clause["mathematicalScopeAccepted"], cid
        seen.add(cid)
        clauses_by_paper[pid].append(cid)
        for field in ("claim", "domain", "law", "costUnits", "boundary"):
            assert isinstance(clause[field], str) and clause[field].strip(), (
                cid,
                field,
            )
        if clause["costUnits"] in NORMALIZED_COST_SCOPES:
            counts["normalizedCostScopeBundles"] += 1

        names = clause["theoremNames"]
        declarations = clause["exactDeclarations"]
        assert names and len(names) == len(set(names)) == len(declarations), cid
        assert set(names) == {entry["name"] for entry in declarations}, cid
        for entry in declarations:
            name, path = entry["name"], entry["source"]
            assert entry["sourceSha256"] == source_digests[path], (cid, name)
            assert clause["scopePartitionReceipt"] in proof_receipts[name], (cid, name)
            assert set(accepted_axioms[name]) <= STANDARD_AXIOMS, (cid, name)
            block = entry.get("exactDeclarationBlock", entry.get("exactDeclaration"))
            block_hash = entry.get(
                "declarationBlockSha256", entry.get("declarationSha256")
            )
            assert block and sha256(block.encode("utf-8")).hexdigest() == block_hash, (
                cid,
                name,
            )
        counts["declarationReferences"] += len(declarations)
        proof_names.update(names)

        if clause.get("primaryLocations") or clause.get("primaryLocation"):
            counts["bundlesWithRetainedPrimaryLocator"] += 1
        else:
            edition = editions[pid]
            assert edition["sections"] and edition["primaryVersion"], cid
            edition_locators[cid] = {
                "paperId": pid,
                "reviewedEditionSections": edition["sections"],
                "editionRecord": CONSTRUCTIONS,
                "exactBundleLocatorVerified": False,
            }

    assert len(seen) == scope["resultBundleCount"]
    assert proof_names == set(scope["resultMappedTheoremNames"])
    assert len(proof_names) == scope["resultMappedExactEndpointCount"]
    assert set(clauses_by_paper) == set(scope["paperIds"])
    assert counts["bundlesWithRetainedPrimaryLocator"] + len(edition_locators) == len(
        seen
    )
    for paper in scope["rows"]:
        pid = paper["paperId"]
        assert (
            paper["mathematicalScopeAccepted"] and paper["sourceAndLawBoundaryRetained"]
        ), pid
        assert clauses_by_paper[pid] == paper["resultBundleIds"], pid

    anchors = [
        "Cryptopals.CollisionPaperErrata.reversed_low_bit_length_mismatch",
        "Cryptopals.CollisionPaperErrata.corrected_zero_based_bridge_length",
        "Cryptopals.CollisionPaperErrata.corrected_processed_count_bridge_length",
    ]
    assert set(anchors) <= proof_names
    return {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": (
            "Every registered mathematical paper clause and its exact local proof "
            "and interpretation boundary."
        ),
        "scopeReceipt": SCOPE,
        "paperIds": scope["paperIds"],
        "registeredClauseCount": len(seen),
        "verifiedScopedClauseCount": len(seen),
        "distinctMappedTheoremNames": len(proof_names),
        "declarationReferences": counts["declarationReferences"],
        "normalizedCostScopeBundles": counts["normalizedCostScopeBundles"],
        "bundlesWithRetainedPrimaryLocator": counts[
            "bundlesWithRetainedPrimaryLocator"
        ],
        "editionLevelLocators": edition_locators,
        "verifiedClauseIdsByPaper": dict(clauses_by_paper),
        "allOriginalPaperClaimsAccepted": False,
        "standaloneWorkBoundInferredFromScopeText": False,
        "freshCombinedSourceBuild": False,
        "theoremNames": anchors,
        "inputSha256Lf": inputs,
        "completeF22T1": True,
        "completeF22": False,
        "completeGoal": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "record"))
    args = parser.parse_args()
    result = check()
    if args.mode == "record":
        RECEIPT.write_bytes(
            (json.dumps(result, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8")
        )
    else:
        assert result == json.loads(RECEIPT.read_bytes()), (
            "The clause receipt differs from the current scope map."
        )
    print(
        json.dumps(
            {
                "passed": True,
                "mode": args.mode,
                "papers": len(result["paperIds"]),
                "clauses": result["registeredClauseCount"],
                "distinctMappedNames": result["distinctMappedTheoremNames"],
                "editionLevelLocators": len(result["editionLevelLocators"]),
            }
        )
    )


if __name__ == "__main__":
    main()
