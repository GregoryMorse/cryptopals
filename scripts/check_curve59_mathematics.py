"""Accept complete challenge-59 mathematics; keep native release separate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_curve_family59_math import check

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/curve-family59-math-proofs.json'
TARGET = 'docs/benchmarks/challenge-finish-f14.json'
DOC = 'docs/CURVE_FAMILY59_MATHEMATICS.md'


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


def rows(mode):
    assert mode in ['finish', 'verify']
    check('verify')
    proof = read(PROOF)
    assert proof['passed'] and proof['completeF14MathematicalDispositions']
    groups = {
        'CurveObservation59': ['full_key_injective', 'full_key_sign', 'coordinate_key_sign',
            'wrong_curve_scalar', 'observed_derived_tag', 'distinct_residue_encodings'],
        'CurvePointAdmission59': ['projected_witness', 'test_exact_order', 'manual_projection',
            'projected_order_from_nonzero', 'lift_from_root_certificate', 'select_within_witness',
            'accepted_coordinate_exists', 'select_complete', 'select_complete_with_work'],
        'CurveCounterFamily59': ['supported', 'admitted', 'report_result', 'count_result',
            'counts_result', 'report_work', 'family_work'],
        'CurveTrialBlocks59': ['initial', 'finish_step', 'finish_steps'],
        'CurveTrialCertificates59': ['trial_210', 'trial_504', 'trial_727'],
        'CurveFamilyPlan59': ['reference_plan', 'reference_sizes', 'reference_wide',
            'selected_order_primes', 'selected_projection_admissions'],
        'CurveFamilyAdmission59': ['selected_cardinality', 'source_work', 'source_bound_from_witness',
            'source_complete', 'source_exact', 'bases_exact', 'computed_counts',
            'computed_sources_complete', 'computed_bases_exact'],
        'CurvePointPrefixes59': ['canonical_lift_210', 'canonical_lift_504', 'canonical_lift_727',
            'official_source_test_budget'],
        'CurveFamilyReadout59': ['collection_work', 'collection_recovers', 'actual_residue_retained',
            'complete_client', 'client_sound', 'wrong_output_impossible', 'actual_crt_work'],
        'CurveFamilyProbability59': ['total_wrong_comparisons', 'tag_failure_count',
            'readout_failure_covered', 'readout_count_bound', 'readout_probability_bound'],
        'CurveChallenge59': ['admission_guard', 'client_reference', 'client_recovers',
            'whole_failure_reference', 'whole_count_bound', 'whole_probability_bound'],
        'CurveFamilyService59': ['encode_canonical', 'encode_injective', 'manual_observation',
            'computed_response', 'wrong_encoding_distinct', 'pair_law_from_kdf_mac', 'complete_model_count_bound'],
    }
    names = ['Cryptopals.' + namespace + '.' + name for namespace, values in groups.items() for name in values]
    names += read('docs/benchmarks/curve-count59-completion-proofs.json')['theoremNames']
    assert len(names) == len(set(names)) and set(names) <= set(proof['theoremNames'])
    domain = [
        'The general counting bonus covers certified prime p >= 5, original signed nonsingular short-Weierstrass inputs and the original supported representation/height domains. Both completed original Schoof and SEA routes preserve successful counts and execute generated exact Schoof after an absent result.',
        'The full readout uses the official certified field, common coefficient -95051, public labels 210/504/727 and secret < 29246302889428143187362802287225875743. Both counter choices compute the three counts; no expected count, factor list or successful point is a client input.',
        'Manual trial division and gcd compute the 17-order plan. Each selected prime divides its count and is coprime to its cofactor. Cauchy supplies a proof witness without assuming cyclicity; the program independently scans canonical roots and screens actual cofactor projections.',
        'The full shared value preserves both canonical coordinates and a distinct infinity tag. The x-only sign identification from challenge 60 is not used for these observations. Either root sign preserves point-admission order.',
        'The service runs the manual common-a scalar program on the submitted full point, then the displayed derive/MAC functions. computed_response proves the actual computed sources have the honest observation normal form and no scalar-program error.',
        'The client receives public values and observed tags, never a secret or residue. Actual scans feed the manual generalized CRT, sufficient LCM interval and final public check.',
        'For every fixed admitted secret, a finite nonempty uniform sample law bounds each unequal canonical-input KDF collision and unequal-key MAC collision by 2^-256. These are explicit model hypotheses, not unconditional concrete SHA-256/HMAC or physical entropy claims. Comparison events need not be independent.',
        'All finite preliminary sampler transcripts are covered by count completion. Width premises occur in cost bounds only. Point construction is deterministic and complete, including exhaustion; published witnesses certify at most 32 coordinate tests per full traversal.',
        'The admission guard and subsequent bases can conservatively require two source traversals (at most 64 coordinate tests without memoization). Readout work is at most 128541 comparisons and 17 CRT updates. Both original/fallback counter work and retained data are charged; supported bit-complexity reconciliation remains F23.',
        'Native source interpretation, original/reference parity, machine limits and final combined release remain separate. This result is mathematical verification of the manual algorithm, not literal AST/compiler or runtime verification.',
    ]
    event = 'Cryptopals.CurveChallenge59.wholeFailure'
    bound = 'Cryptopals.CurveChallenge59.whole_probability_bound'
    row = dict(challenge=59, mathematicalDispositionAccepted=True,
        status='complete-manual-mathematics-under-explicit-finite-canonical-kdf-mac-laws',
        claim='Both complete original curve counters feed computed factor/point admissions and manual CRT recovery, with whole wrong-or-absent failure <=2^-128 under the explicit canonical-input KDF/MAC laws.',
        domain=domain, researchPaperIds=['P26', 'P27', 'P28', 'P29', 'P30', 'P30a'], exactTheoremNames=names,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event,
        emptyWholeBadEventTheorem=None, wholeFailureAllocationTheorem=bound,
        nativeEvidence='Pure mathematical source/name/axiom evidence; protected files were hash-checked without source inspection, import or execution.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
    probability = dict(challenge=59, status='conditional-complete-finite-canonical-derived-tag-bound',
        algorithmRandomized=True, preliminarySamplerMayBeRandom=True, environmentMayBeRandom=True,
        boundKind='conditional-finite-pair-count', wholeBadEvent=event, emptyEventTheorem=None,
        wholeAllocationTheorem=bound,
        applicableEvents=dict(wrong='covered by the complete wrong/true derived-tag equality union',
            no_answer='covered: count completion, source admissions, scans, CRT and final guards are joined',
            true_candidate_rejection='covered, including first wrong matches, CRT inconsistency and public-check rejection',
            calibration_rejection='not applicable: no calibration',
            exhaustion='both counter admission aborts and full coordinate/scan caps are covered; short prefixes are certified',
            fallback_failure='generated exact Schoof completes on the original certified prime/nonsingular domain'),
        domain=domain, samplingLaw='finite uniform sample law with canonical-input KDF and unequal-key MAC pair bounds; no comparison independence',
        fullDerivedTagPairLawRequired=True, kdfAndMacTermsIncluded=True, concreteShaHmacPopulationLawProved=False,
        countBoundTheorem='Cryptopals.CurveFamilyService59.complete_model_count_bound',
        pairCountTheorem='Cryptopals.CurveFamilyProbability59.total_wrong_comparisons', wrongComparisonCount=128524,
        allRejectedAndExhaustedBranchesIncluded=True, boundCoversWrongAndAbsentOutputs=True,
        wholeFailureBound=dict(numerator=1, denominator=2**128), engineeringTarget=dict(numerator=1, denominator=2**128),
        allocationComponents=[dict(numerator=128524, denominator=2**256), dict(numerator=128524, denominator=2**256)],
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[59], mathematicalRows=[row], probabilityRows=[probability],
        completeF14MathematicalDispositions=True, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
        sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256={},
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_curve59_mathematics.py', DOC]},
        nativeCodeChanged=False, nativeCodeExecuted=False, protectedHostDraftRead=False, protectedHostDraftImported=False,
        completeR104e2=False, completeMathematics=False, completeGoal=False, deferredChallengeIds=[47, 48], nextChallenge=60)
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallenge=59, exactNames=len(names),
                         conditionalCanonicalObservationLawsRequired=True, nextChallenge=60)))


if __name__ == '__main__':
    rows(sys.argv[1])
