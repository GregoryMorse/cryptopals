"""Accept the full challenge-58 mathematics, keeping native release separate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_kangaroo_readout58 import check

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/challenge58-readout-math-proofs.json'
TARGET = 'docs/benchmarks/challenge-finish-f13.json'


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


def rows(mode):
    assert mode in ['finish', 'verify']
    check('verify')
    proof = read(PROOF)
    assert proof['passed'] and proof['completeF13MathematicalDispositions']
    groups = {
        'ConfinementPlan58': ['official_factor_plan', 'official_plan_counts', 'first_seed_computed',
            'computed_seed_base_value', 'computed_base_order', 'official_seed_tests'],
        'KangarooReadout58': ['fallback_count_result', 'fallback_exact', 'fallback_probe_bound', 'interval_complete',
            'interval_work_bound', 'inclusive_endpoints', 'manual_variants_agree', 'residue_recovers', 'client_complete',
            'collection_and_crt_work', 'published_intervals_complete', 'published_interval_work', 'confinement_interval_work'],
        'KangarooReadoutWork58': ['collected_length', 'all_observation_work'],
        'KangarooReadoutProbability58': ['total_wrong_comparisons', 'tag_failure_count', 'whole_failure_covered',
            'whole_failure_empty', 'whole_count_bound', 'whole_probability_bound'],
        'SubgroupReadoutProbability57': ['derived_service_pair_bound'],
        'FiniteIntervalWalk': ['cached_advance_eq', 'tame_invariant', 'wild_invariant', 'candidate_of_collision',
            'candidate_sound', 'chase_sound', 'chase_cost_le', 'chase_distance_budget'],
        'CompleteIntervalWalk': ['trial_sound', 'trial_cost_le', 'interval_power_unique', 'complete_recovery', 'solve_cost_le'],
        'ConfiguredGroupSearch': ['python_reference', 'csharp_reference', 'python_exact', 'csharp_exact', 'variants_agree'],
        'ConfiguredSearchCounts': ['array_result', 'split_result', 'array_probe_bound', 'split_probe_bound', 'source_worst_case'],
        'Kangaroo': ['published_generator_exact_order', 'published_reduced_base_exact_order', 'quotient_reconstruction',
            'quotient_within_host_interval', 'published_quotient_width_bound', 'official_walk_and_table_iteration_caps'],
    }
    names = ['Cryptopals.' + namespace + '.' + name for namespace, values in groups.items() for name in values]
    assert set(names) <= set(proof['theoremNames'])
    domain = [
        'The official prime-order group, computed seven-factor cofactor scan, computed ascending seed admissions and exact-order certificates; secret < subgroupOrder.',
        'The client takes publicElement, complete observed tags, public walk budgets/jumps and table hash, with no secret, residue, successful collision or quotient input.',
        'Honest observations and publicElement = generatorUnit^secret; complete KDF/tag observation law is a separate visible premise.',
        'Observed incremental scans feed manual generalized CRT, transformed public target, actual tame/wild walk, complete shifted manual BSGS, reconstruction and derived final guards.',
        'Both manual table layouts compute the same result under arbitrary hashes; inclusive interval endpoints, duplicate points, failed walks and full fallback are covered.',
        'The finite nonempty uniform whole-input law allocates at most 2*2^-256 to each wrong/true complete derived-tag pair, including separate KDF and unequal-key MAC terms. Comparison events need not be independent.',
        'Work charges 28 seed tests, 174198 comparisons, seven CRT updates, all failed walk updates and worst-case table-slot probes; these are separate operation units, not physical runtime or bit complexity.',
        'Both published intervals are complete for every admitted exponent. The confinement quotient is derived from the computed residue and reduced-base order.',
        'The pair law is explicit, not a proof of concrete SHA-256/HMAC or physical entropy. Native source interpretation, runtime/reference parity and final release stay separate.',
    ]
    event = 'Cryptopals.KangarooReadoutProbability58.wholeFailure'
    bound = 'Cryptopals.KangarooReadoutProbability58.whole_probability_bound'
    row = dict(challenge=58, mathematicalDispositionAccepted=True,
        status='complete-manual-mathematics-under-explicit-full-derived-tag-pair-law',
        claim='Computed observed residue, actual kangaroo walk and complete manual BSGS recover the exact scalar with all failed-walk/fallback work charged and conditional whole failure <=2^-128.',
        domain=domain, researchPaperIds=['P25', 'P26'], exactTheoremNames=names,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event,
        emptyWholeBadEventTheorem=None, wholeFailureAllocationTheorem=bound,
        nativeEvidence='Pure mathematical source/name/axiom evidence; protected files were hash-checked without reading or importing them.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
    probability = dict(challenge=58, status='conditional-complete-finite-derived-tag-pair-bound',
        algorithmRandomized=False, environmentMayBeRandom=True, boundKind='conditional-finite-pair-count',
        wholeBadEvent=event, emptyEventTheorem=None, wholeAllocationTheorem=bound,
        applicableEvents=dict(wrong='covered by the complete wrong/true tag-equality union',
            no_answer='covered: observed scans, manual CRT, interval fallback and final guards are complete on separation',
            true_candidate_rejection='covered, including ambiguity-induced wrong first matches and final rejection',
            calibration_rejection='not applicable: no calibration',
            exhaustion='seed/scan admissions proved complete; arbitrary finite failed walk is charged before fallback',
            fallback_failure='manual BSGS is proved complete for the full inclusive interval under arbitrary hashes'),
        domain=domain, samplingLaw='finite uniform whole-input law with the displayed complete derived-tag pair bound; no comparison independence',
        fullDerivedTagPairLawRequired=True, kdfAndMacTermsIncluded=True, concreteShaHmacPopulationLawProved=False,
        countBoundTheorem='Cryptopals.KangarooReadoutProbability58.whole_count_bound',
        pairCountTheorem='Cryptopals.KangarooReadoutProbability58.total_wrong_comparisons', wrongComparisonCount=174191,
        allRejectedAndExhaustedBranchesIncluded=True, boundCoversWrongAndAbsentOutputs=True,
        wholeFailureBound=dict(numerator=1, denominator=2**128), engineeringTarget=dict(numerator=1, denominator=2**128),
        allocationComponents=[dict(numerator=174191, denominator=2**256), dict(numerator=174191, denominator=2**256)],
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[58], mathematicalRows=[row], probabilityRows=[probability],
        completeF13MathematicalDispositions=True, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
        sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256={},
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_kangaroo58_mathematics.py', 'docs/CHALLENGE58_MATHEMATICS.md']},
        nativeCodeChanged=False, nativeCodeExecuted=False, protectedHostDraftRead=False, protectedHostDraftImported=False,
        completeR104e2=False, completeMathematics=False, completeGoal=False, deferredChallengeIds=[47, 48], nextChallenge=59)
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallenge=58, exactNames=len(names),
                         conditionalPairLawRequired=True, nextChallenge=59)))


if __name__ == '__main__':
    rows(sys.argv[1])
