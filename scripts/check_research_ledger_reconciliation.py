"""Reconcile the current challenge, paper, and probability ledgers locally."""

import argparse
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "docs" / "benchmarks"
RECEIPT = BENCH / "research-ledger-reconciliation.json"
PAPER_IDS = {f"P{number}" for number in range(1, 42)} | {"P30a", "P40a"}
ENGINEERING_TARGET = Fraction(1, 2**128)


def fraction(value):
    return Fraction(value["numerator"], value["denominator"])


def check():
    inputs = {}

    def read(path):
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        inputs[path.relative_to(ROOT).as_posix()] = sha256(raw).hexdigest()
        return raw.decode("utf-8")

    def load(name):
        return json.loads(read(BENCH / (name + ".json")))

    papers = load("paper-scope-all-43")
    mathematics = load("challenge-mathematics-1-66")
    probability = load("mathematical-probability-ledger")
    assert papers["passed"] and papers["allRequiredPaperSubsetsAccepted"]
    assert papers["allActualDomainsLawsCostAndErrataBoundariesRetained"]
    assert not papers["wholeOriginalPapersOrSecurityReductionsClaimed"]
    assert not papers["allPaperProbabilityLawsUnconditional"]
    assert papers["paperCount"] == len(papers["paperIds"]) == len(PAPER_IDS)
    assert set(papers["paperIds"]) == PAPER_IDS
    assert [row["paperId"] for row in papers["rows"]] == papers["paperIds"]
    assert all(row["mathematicalScopeAccepted"] and row["sourceAndLawBoundaryRetained"]
               for row in papers["rows"])
    paper_index = read(ROOT / "docs" / "PAPER_SCOPE_ALL_43.md")
    assert re.findall(r"^\| (P\d+a?) \|", paper_index, re.M) == papers["paperIds"]

    coverage_fields = ("requiredChallengeIds", "acceptedChallengeIds", "acceptedContiguousChallengeIds",
                       "deferredChallengeIds", "remainingChallengeIds", "nextChallenge",
                       "firstUnacceptedChallenge", "all66MathematicalRowsPresent", "completeMathematics")
    assert all(mathematics[field] == probability[field] for field in coverage_fields)
    assert mathematics["passed"] and probability["passed"]
    required = mathematics["requiredChallengeIds"]
    accepted = mathematics["acceptedChallengeIds"]
    remaining = mathematics["remainingChallengeIds"]
    assert required == list(range(1, 67))
    assert accepted == sorted(set(required) - set(remaining))
    assert remaining == sorted(set(required) - set(accepted))
    assert mathematics["acceptedContiguousChallengeIds"] == list(range(1, min(remaining, default=67)))
    assert mathematics["deferredChallengeIds"] == []
    assert mathematics["nextChallenge"] == mathematics["firstUnacceptedChallenge"] == min(remaining, default=None)
    assert [row["challenge"] for row in mathematics["rows"]] == accepted
    assert [row["challenge"] for row in probability["rows"]] == accepted
    for math_row, prob_row in zip(mathematics["rows"], probability["rows"], strict=True):
        assert math_row["mathematicalDispositionAccepted"]
        assert set(math_row["researchPaperIds"]) <= PAPER_IDS
        assert math_row["wholeBadEvent"] == prob_row["wholeBadEvent"]
        assert prob_row["boundCoversWrongAndAbsentOutputs"]
        assert fraction(prob_row["wholeFailureBound"]) <= fraction(prob_row["engineeringTarget"]) == ENGINEERING_TARGET
        assert math_row["emptyWholeBadEventTheorem"] == prob_row["emptyEventTheorem"]
        assert math_row.get("wholeFailureAllocationTheorem") == prob_row.get("wholeAllocationTheorem")

    math_by_id = {row["challenge"]: row for row in mathematics["rows"]}
    prob_by_id = {row["challenge"]: row for row in probability["rows"]}

    md4 = load("paper-scope-p19-p20")
    md4_notes = read(ROOT / "docs" / "MD4_ERRATA.md")
    read(ROOT / "docs" / "MD4_PRIMARY_VERSION_REVIEW.md")
    assert md4["passed"] and md4["completeSourceFailureEventEmpty"]
    assert not md4["actualMD4SamplingLawProved"] and not md4["actualPaperOptimizedAverageProved"]
    assert md4["paperIds"] == math_by_id[55]["researchPaperIds"] == ["P19", "P20"]
    errata = md4["errataDispositions"]
    assert len(errata) == len({entry["id"] for entry in errata}) == 14
    unresolved = [entry["id"] for entry in errata if entry["classification"] == "unresolved-layout-or-transcription"]
    assert unresolved == ["P20-T1", "P20-T2", "P20-T3", "P20-T4"]
    assert "14 version-specific errata/model dispositions" in md4_notes
    assert "Four extraction/layout observations remain\nunconfirmed" in md4_notes
    md4_empty = prob_by_id[55]["emptyEventTheorem"]
    assert md4_empty == "Cryptopals.MD4CompleteSchedule55.no_wrong_or_exhaustion"
    assert md4_empty in md4["theoremNames"] and fraction(prob_by_id[55]["wholeFailureBound"]) == 0
    md4_complete = "Cryptopals.MD4HostComplete55.complete_counted_collision"
    assert md4_complete in md4["theoremNames"]

    rc4_host = load("rc4-host56-proofs")
    rc4_scope = load("paper-scope-p21-p24")
    rc4 = prob_by_id[56]
    assert rc4_host["passed"] and rc4_scope["passed"]
    assert rc4["populationHypothesis"] == "Cryptopals." + rc4_host["populationHypothesis"]
    assert rc4["boundKind"] == "conditional-measure-bound" and rc4["measureProbabilityLawRequired"]
    assert not rc4["populationHypothesisProved"] and not rc4_host["populationHypothesisProved"]
    assert not rc4_host["unconditionalFailureBoundCertified"]
    assert rc4["calibrationStagePresent"] and rc4["calibrationRejectionIncluded"]
    assert sum(map(fraction, rc4["allocationComponents"])) == fraction(rc4["wholeFailureBound"]) == Fraction(3, 2**130)
    assert rc4_host["conditionalTotalFailureBound"] == "3*2^-130 < 2^-128"
    rc4_bound = rc4["wholeAllocationTheorem"]
    assert rc4_bound in rc4_scope["theoremNames"] and rc4_bound in rc4_host["theoremNames"]

    curve_count = load("curve-count59-completion-proofs")
    curve_family = load("curve-family59-math-proofs")
    assert {"P28", "P29", "P30", "P30a"} <= set(math_by_id[59]["researchPaperIds"])
    assert curve_count["passed"] and curve_count["completeOriginalCounterCompletion59"]
    assert curve_count["primeFieldDomainExplicit"] and curve_count["wholeCounterFailureEventEmpty"]
    assert curve_family["passed"] and curve_family["bothOriginalCounterRoutesJoined"]
    assert curve_family["computedCardinalitiesNotRuntimeFixtures"] and curve_family["conditionalTagPairLawExplicit"]
    assert not curve_family["unconditionalTagProbabilityClaimed"]
    curve_endpoints = ["Cryptopals.CurveCountReadout59.classical_result", "Cryptopals.CurveCountReadout59.classical_work",
                       "Cryptopals.CurveCountReadout59.sea_result", "Cryptopals.CurveCountReadout59.sea_work",
                       "Cryptopals.CurveCountFailure59.both_manual_routes", "Cryptopals.CurveCountFailure59.whole_failure_empty"]
    assert set(curve_endpoints) <= set(curve_count["theoremNames"])
    curve_bound = prob_by_id[59]["wholeAllocationTheorem"]
    assert curve_bound in curve_family["theoremNames"]
    assert prob_by_id[59]["fullDerivedTagPairLawRequired"] and not prob_by_id[59]["concreteShaHmacPopulationLawProved"]

    guide = read(ROOT / "docs" / "RESEARCH_PAPERS.md")
    overview = guide.split("## Current ledger reconciliation\n", 1)[1].split("\n## ", 1)[0]
    assert f"**{len(papers['paperIds'])} accepted paper scopes**" in overview
    assert f"**{len(accepted)} accepted challenge rows**" in overview
    assert f"**{len(remaining)} open challenge rows**" in overview
    assert f"challenge {mathematics['nextChallenge']} is next in order" in overview
    assert ", ".join(map(str, remaining)) in overview
    assert "Schoof and SEA" in overview and "conditional finite pair law" in overview
    assert "`3 * 2^-130`" in overview and "`H_RC4` remains an explicit premise" in overview
    assert "14 edition-specific dispositions" in overview and "four unresolved observations" in overview

    return {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": "Cross-ledger coverage, bonus counter domains, MD4 dispositions and conditional probability claims",
        "paperIds": papers["paperIds"],
        "paperResultBundles": papers["resultBundleCount"],
        "acceptedChallengeIds": accepted,
        "acceptedContiguousChallengeIds": mathematics["acceptedContiguousChallengeIds"],
        "remainingChallengeIds": remaining,
        "deferredChallengeIds": mathematics["deferredChallengeIds"],
        "nextChallenge": mathematics["nextChallenge"],
        "md4ErrataIds": [entry["id"] for entry in errata],
        "md4UnresolvedObservationIds": unresolved,
        "rc4PopulationHypothesis": rc4["populationHypothesis"],
        "rc4PopulationHypothesisProved": False,
        "rc4ConditionalWholeFailureBound": rc4["wholeFailureBound"],
        "rc4CalibrationRejectionIncluded": True,
        "curveBonusCounterTheorems": curve_endpoints,
        "curveWholeChallengePairLawProved": False,
        "theoremNames": [md4_empty, md4_complete, rc4_bound, *curve_endpoints, curve_bound],
        "inputSha256Lf": inputs,
        "completeF22T3": True,
        "completeF22": False,
        "completeGoal": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "record"))
    args = parser.parse_args()
    result = check()
    if args.mode == "record":
        RECEIPT.write_bytes((json.dumps(result, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8"))
    else:
        assert result == json.loads(RECEIPT.read_bytes()), "The reconciliation receipt differs from the current inputs."
    print(json.dumps({"passed": True, "mode": args.mode, "paperScopes": len(result["paperIds"]),
                      "acceptedChallengeRows": len(result["acceptedChallengeIds"]),
                      "openChallengeRows": len(result["remainingChallengeIds"]), "nextChallenge": result["nextChallenge"]}))


if __name__ == "__main__":
    main()
