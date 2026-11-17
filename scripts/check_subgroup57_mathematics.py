"""Accept mathematical subgroup readout without the protected host draft."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_subgroup_readout57 import check

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/challenge57-readout-math-proofs.json'
TARGET = 'docs/benchmarks/challenge-finish-f12.json'


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


def rows(mode):
    assert mode in ['finish', 'verify']
    check('verify')
    proof = read(PROOF)
    assert proof['passed'] and proof['completeF12MathematicalDispositions']
    groups = {
        'SubgroupReadout57': ['collection_recovers', 'collection_work', 'records_consistent', 'complete_client', 'official_lcm_wide', 'official_complete'],
        'SubgroupReadoutWork57': ['actual_residue_retained', 'every_match_is_actual', 'fold_result', 'fold_work',
            'seed_result', 'official_seed_work', 'computed_seed_base_value', 'official_total_seed_tests', 'official_crt_steps'],
        'SubgroupReadoutProbability57': ['total_wrong_comparisons', 'derived_service_pair_bound', 'tag_failure_count',
            'whole_failure_covered', 'whole_count_bound', 'whole_probability_bound'],
        'SubgroupPlan57': ['official_factor_plan', 'official_plan_query_count', 'official_plan_comparison_budget', 'computed_seed_exact_order'],
        'GeneralizedCrtCorrectness': ['run_none_iff_unsatisfiable', 'solution_set', 'unique_canonical_solution'],
        'SubgroupSource57': ['scan_completes_with_cost', 'distinct_wrong_power', 'encode_integer_injective', 'unit_value_power'],
    }
    names = ['Cryptopals.' + namespace + '.' + name for namespace, values in groups.items() for name in values]
    assert set(names) <= set(proof['theoremNames'])
    domain = [
        'The public official factor/cofactor plan, computed accepted seeds and exact subgroup-order certificates; canonical scalar secret < baseOrder.',
        'The mathematical client receives observed complete tags, bases, generator/public value and public bounds, with no secret or successful-candidate input.',
        'Honest observations equal the complete tag of the actual subgroup power, and the public value equals generator^secret.',
        'All matches retain the actual residue. On the no-wrong-versus-true-match domain, finite first matches plus manual generalized CRT and range/public checks return the exact scalar.',
        'A finite nonempty uniform whole-input model gives each distinct wrong/true full-derived-service pair collision mass at most 2*2^-256, either directly or through separate KDF and unequal-key final-tag allocations.',
        'No independence between comparisons is assumed. The conditional full-service model is not a proof of SHA-256/HMAC collision resistance or a physical randomness law.',
        'Finite counts are at most 48 seed tests, 268069 tag comparisons, twelve observations and twelve manual CRT updates; Euclid/inverse and trial-divisor programs retain their separate finite operation units.',
        'Native interpretation, runtime/reference parity and the six protected challenge-57 files remain outside this mathematical pass.',
    ]
    event = 'Cryptopals.SubgroupReadoutProbability57.wholeFailure'
    bound = 'Cryptopals.SubgroupReadoutProbability57.whole_probability_bound'
    row = dict(challenge=57, mathematicalDispositionAccepted=True,
        status='complete-manual-mathematics-under-explicit-full-derived-tag-pair-law',
        claim='Computed subgroup admissions, observed finite scans, manual generalized CRT, canonical range and public-power checks return the exact scalar outside the full wrong-tag union, with conditional whole failure <=2^-128.',
        domain=domain, researchPaperIds=['P7', 'P26'], exactTheoremNames=names,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event,
        emptyWholeBadEventTheorem=None, wholeFailureAllocationTheorem=bound,
        nativeEvidence='Mathematical source and exact hash/axiom evidence only; protected files were hash-checked without reading, importing or executing them.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
    probability = dict(challenge=57, status='conditional-complete-finite-derived-tag-pair-bound',
        algorithmRandomized=False, environmentMayBeRandom=True, boundKind='conditional-finite-pair-count',
        wholeBadEvent=event, emptyEventTheorem=None, wholeAllocationTheorem=bound,
        applicableEvents=dict(wrong='covered by some wrong-versus-true full derived-tag equality',
            no_answer='covered: safe scans, CRT and final checks are proved complete',
            true_candidate_rejection='covered: a tag ambiguity can cause a wrong first match or final public rejection',
            calibration_rejection='not applicable: no calibration',
            exhaustion='safe finite residue scans complete; official seed selection succeeds within four tests per order',
            fallback_failure='not applicable: no randomized fallback'),
        domain=domain, samplingLaw='finite uniform whole-input law with the displayed full-service per-pair collision bound; comparison events may be dependent',
        fullDerivedTagPairLawRequired=True, kdfAndMacTermsIncluded=True, concreteShaHmacPopulationLawProved=False,
        countBoundTheorem='Cryptopals.SubgroupReadoutProbability57.whole_count_bound',
        pairCountTheorem='Cryptopals.SubgroupReadoutProbability57.total_wrong_comparisons', wrongComparisonCount=268057,
        allRejectedAndExhaustedBranchesIncluded=True, boundCoversWrongAndAbsentOutputs=True,
        wholeFailureBound=dict(numerator=1, denominator=2**128), engineeringTarget=dict(numerator=1, denominator=2**128),
        allocationComponents=[dict(numerator=268057, denominator=2**256), dict(numerator=268057, denominator=2**256)],
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[57], mathematicalRows=[row], probabilityRows=[probability],
        completeF12MathematicalDispositions=True, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
        sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256={},
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_subgroup57_mathematics.py', 'docs/CHALLENGE57_MATHEMATICS.md']},
        nativeCodeChanged=False, nativeCodeExecuted=False, protectedHostDraftRead=False, protectedHostDraftImported=False,
        completeR104e2=False, completeMathematics=False, completeGoal=False, deferredChallengeIds=[47, 48], nextChallenge=58)
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallenge=57, exactNames=len(names),
                         conditionalPairLawRequired=True, nextChallenge=58)))


if __name__ == '__main__':
    rows(sys.argv[1])
