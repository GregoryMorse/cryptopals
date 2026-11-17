"""Accept the agreed full conditional RC4 guarantee using pinned evidence."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/paper-scope-p21-p24.json'
TARGET = 'docs/benchmarks/challenge-finish-f11.json'


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


def check(mode):
    assert mode in ['finish', 'verify']
    verified = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'outputs/research/mathematics/checkpoint_paper_scope_p21_p24.py'), 'verify'],
                              cwd=ROOT, capture_output=True, text=True, encoding='utf8')
    assert verified.returncode == 0, verified.stdout + verified.stderr
    proof = read(PROOF)
    assert proof['passed'] and proof['completeR104b5'] and proof['cachedArithmeticVerified']
    assert not proof['populationHypothesisProved'] and not proof['unconditionalTotalRecoveryProved']
    assert proof['checkedExactNames'] == 265 and proof['newQueries'] == 0
    groups = {
        'RC4HostResult56': ['recover_failure_iff', 'finish_failure_iff', 'conditional_finish_failure_130_tripled',
                           'conditional_finish_failure_128', 'minimum_query_budget', 'minimum_query_counter_safe'],
        'RC4HostMargin56': ['manual_winner_eq_model', 'manual_margin_eq_model', 'margin_guard_iff_certificate'],
        'RC4ReferenceHistogramLoop': ['tally_resume', 'tally_ciphertext_eq_alignment'],
        'RC4ScoreMomentTotal': ['all_integer_guards_iff', 'interior_implies_actual_moments', 'uniform_key_rejection_130'],
        'RC4ScoreMomentAttack': ['direct_integer_wrong_or_no_certificate_129'],
    }
    names = ['Cryptopals.' + ns + '.' + name for ns, values in groups.items() for name in values]
    assert set(names) <= set(proof['theoremNames'])
    domain = [
        'Arbitrary thirty-byte cookie; the observed-histogram integer-score and strict-margin route includes operational calibration.',
        'H_RC4 is the explicit, unproved slackened moment-interior hypothesis for actual uniform 128-bit-key z16/z32 laws and all XOR shifts.',
        'Independent uniform keys within calibration and within each attack alignment, displayed measurable finite probability spaces and calibration/attack product law.',
        'At least 53687091200 calibration keys and exactly 1016985400 attack samples at each of sixteen alignments; all finite draws are supplied.',
        'Calibration rejection, any wrong byte, true-byte margin rejection and no release are all in the whole finish != some cookie event.',
        'Cached observations support H_RC4 without proving it. The separate optional empirical validation is not substituted for the operational guarantee; its rejection is not covered by that separate validation theorem.',
        'Native runtime/reference behavior, OS/resource failures, unproved physical entropy laws and unconditional population guarantees remain outside this mathematical acceptance.',
    ]
    event = 'Cryptopals.RC4HostResult56.finish != some cookie'
    allocation = 'Cryptopals.RC4HostResult56.conditional_finish_failure_128'
    row = dict(challenge=56, mathematicalDispositionAccepted=True,
        status='whole-cookie-guarantee-proved-under-explicit-H_RC4-and-sampling-law',
        claim='The complete operational calibration and actual histogram/score/margin finish has wrong-or-no-release probability at most 3*2^-130 < 2^-128, including calibration rejection.',
        domain=domain, researchPaperIds=['P21', 'P22', 'P23', 'P24'], exactTheoremNames=names,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event, emptyWholeBadEventTheorem=None,
        wholeFailureAllocationTheorem=allocation, nativeEvidence='Mathematical source/name, integer cache and probability evidence only; no native code read or executed.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
    probability = dict(challenge=56, status='conditional-complete-measure-bound-with-calibration-rejection',
        algorithmRandomized=True, environmentMayBeRandom=True, boundKind='conditional-measure-bound', wholeBadEvent=event,
        emptyEventTheorem=None, wholeAllocationTheorem=allocation,
        applicableEvents=dict(wrong='included: any wrong selected byte across the complete cookie',
            no_answer='included: any no-release outcome',
            true_candidate_rejection='included: missing strict margin for any true byte',
            calibration_rejection='included: any failed operational first/second-moment guard',
            exhaustion='included: final no certificate or no release after the complete fixed sample budgets',
            fallback_failure='not applicable: no additional randomized fallback'),
        domain=domain, samplingLaw='displayed product probability law with independent uniform keys within each stream and explicit H_RC4',
        populationHypothesis='Cryptopals.RC4ScoreMomentTotal.H_RC4', populationHypothesisProved=False,
        measureProbabilityLawRequired=True, calibrationStagePresent=True, calibrationRejectionIncluded=True,
        extraFallbackStagePresent=False, boundCoversWrongAndAbsentOutputs=True,
        wholeFailureBound=dict(numerator=3, denominator=2**130), engineeringTarget=dict(numerator=1, denominator=2**128),
        allocationComponents=[dict(numerator=1, denominator=2**130), dict(numerator=1, denominator=2**129)],
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[56], mathematicalRows=[row], probabilityRows=[probability],
        completeF11MathematicalDispositions=True, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
        sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256={},
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_rc4_challenge56.py', 'docs/CHALLENGE56_MATHEMATICS.md']},
        exactQueriesReused=True, cachedArithmeticRechecked=True, populationHypothesisProved=False,
        freshCombinedSourceBuild=False, newRC4Queries=0, nativeCodeChanged=False, nativeCodeExecuted=False,
        completeR104e2=False, completeMathematics=False, completeGoal=False, deferredChallengeIds=[47, 48], nextChallenge=57)
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallenge=56, conditionalOnH_RC4=True,
                         exactReusedEndpoints=len(names), newRC4Queries=0, nextChallenge=57)))


if __name__ == '__main__':
    check(sys.argv[1])
